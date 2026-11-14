import datetime
from collections.abc import Mapping
from django.apps import apps
from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models
from django.db.models.signals import m2m_changed
from django.contrib.auth.models import User
from django.utils import timezone


def get_session_inactivity_timeout_seconds(default=1800):
    """
    Safely coerces settings.SESSION_INACTIVITY_TIMEOUT to a positive integer
    number of seconds, falling back to `default` (1800s / 30 min) on invalid values.
    """
    raw_value = getattr(settings, 'SESSION_INACTIVITY_TIMEOUT', default)
    if isinstance(raw_value, bool):
        return default
    try:
        seconds = int(raw_value)
    except (TypeError, ValueError):
        return default
    return seconds if seconds > 0 else default


class Section(models.Model):
    """
    Represents a student cohort (e.g., BSIT-3A), not a subject-specific class.
    Students in a section can enroll in multiple subjects, and subjects/quizzes
    can target multiple sections.
    """
    name = models.CharField(max_length=64)
    academic_year = models.CharField(max_length=20, blank=True)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['name', 'academic_year']
        constraints = [
            models.UniqueConstraint(
                fields=['name', 'academic_year'],
                name='unique_section_name_academic_year',
            )
        ]

    def clean(self):
        super().clean()
        if self.name is not None:
            self.name = self.name.strip()
        if self.academic_year is not None:
            self.academic_year = self.academic_year.strip()
        if not self.name:
            raise ValidationError({'name': 'Section name cannot be blank.'})

    def __str__(self):
        if self.academic_year:
            return f"{self.name} ({self.academic_year})"
        return self.name


class Subject(models.Model):
    """
    Represents an academic course/subject (e.g., IAS101 - Information Assurance and Security).
    Only approved instructors may be assigned to teach a subject.
    """
    code = models.CharField(max_length=32, unique=True)
    name = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    instructors = models.ManyToManyField(
        'InstructorProfile',
        related_name='subjects',
        blank=True,
    )
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['code', 'name']

    def clean(self):
        super().clean()
        if self.code is not None:
            self.code = self.code.strip()
        if self.name is not None:
            self.name = self.name.strip()
        if not self.code:
            raise ValidationError({'code': 'Subject code cannot be blank.'})
        if not self.name:
            raise ValidationError({'name': 'Subject name cannot be blank.'})
        if self.pk and self.instructors.exclude(status='APPROVED').exists():
            raise ValidationError({
                'instructors': 'Only approved instructors may be assigned to teach a subject.'
            })

    def __str__(self):
        return f"{self.code} - {self.name}"


class StudentProfile(models.Model):
    user = models.OneToOneField(
        User,
        on_delete=models.CASCADE,
        related_name='student_profile'
    )
    full_name = models.CharField(max_length=200)
    student_id = models.CharField(max_length=50, unique=True)
    section = models.ForeignKey(
        Section,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='students',
    )
    enrolled_subjects = models.ManyToManyField(
        Subject,
        related_name='enrolled_students',
        blank=True,
    )

    def __str__(self):
        return f"{self.full_name} ({self.student_id})"


class InstructorProfile(models.Model):
    """
    Manages instructor registration, academic affiliation, and administrator approval lifecycle.
    Enforces that access to instructor features is strictly gated by the single status field.
    """
    STATUS_CHOICES = (
        ('PENDING', 'Pending Approval'),
        ('APPROVED', 'Approved'),
        ('REJECTED', 'Rejected'),
    )

    user = models.OneToOneField(
        User,
        on_delete=models.CASCADE,
        related_name='instructor_profile'
    )
    full_name = models.CharField(max_length=200)
    department = models.CharField(max_length=200, blank=True)
    status = models.CharField(
        max_length=16,
        choices=STATUS_CHOICES,
        default='PENDING',
        db_index=True
    )
    requested_at = models.DateTimeField(auto_now_add=True)
    reviewed_at = models.DateTimeField(null=True, blank=True)
    reviewed_by = models.ForeignKey(
        User,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='reviewed_instructors'
    )
    rejection_reason = models.TextField(blank=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=models.Q(status__in=['PENDING', 'APPROVED', 'REJECTED']),
                name='valid_instructor_status'
            )
        ]

    def is_authorized(self):
        return self.status == 'APPROVED'

    def approve(self, reviewer):
        """
        Approves the instructor application.
        Only users in the Administrator group or superusers may approve.
        Records reviewer, review timestamp, and clears any previous rejection reason.
        """
        if not reviewer or not (reviewer.is_superuser or reviewer.groups.filter(name='Administrator').exists()):
            raise PermissionError("Only administrators are authorized to approve instructor profiles.")
        self.status = 'APPROVED'
        self.reviewed_by = reviewer
        self.reviewed_at = timezone.now()
        self.rejection_reason = ''
        self.save(update_fields=['status', 'reviewed_by', 'reviewed_at', 'rejection_reason'])
        AuditLog = apps.get_model('quiz', 'AuditLog')
        AuditLog.objects.create(
            actor=reviewer,
            actor_username=reviewer.username,
            action='INSTRUCTOR_APPROVED',
            status='APPROVED',
            details=f"Instructor '{self.user.username}' was approved by administrator '{reviewer.username}'."
        )

    def reject(self, reviewer, reason=''):
        """
        Rejects the instructor application.
        Only users in the Administrator group or superusers may reject.
        Records reviewer, review timestamp, and rejection reason.
        """
        if not reviewer or not (reviewer.is_superuser or reviewer.groups.filter(name='Administrator').exists()):
            raise PermissionError("Only administrators are authorized to reject instructor profiles.")
        self.status = 'REJECTED'
        self.reviewed_by = reviewer
        self.reviewed_at = timezone.now()
        self.rejection_reason = reason or ''
        self.save(update_fields=['status', 'reviewed_by', 'reviewed_at', 'rejection_reason'])
        if self.pk:
            self.subjects.clear()
        AuditLog = apps.get_model('quiz', 'AuditLog')
        AuditLog.objects.create(
            actor=reviewer,
            actor_username=reviewer.username,
            action='INSTRUCTOR_REJECTED',
            status='REJECTED',
            details=f"Instructor '{self.user.username}' was rejected by administrator '{reviewer.username}'. Reason: {self.rejection_reason}"
        )

    def __str__(self):
        return f"{self.full_name} ({self.user.username}) [{self.status}]"


def _validate_subject_instructors_m2m(sender, instance, action, reverse, model, pk_set, **kwargs):
    """
    Service/model-layer enforcement ensuring only APPROVED instructors can be
    assigned to teach a Subject (whether added via subject.instructors.add(...)
    or instructor_profile.subjects.add(...)).
    """
    if action != 'pre_add' or not pk_set:
        return

    if reverse:
        # `instance` is an InstructorProfile; `pk_set` are Subject PKs
        if not instance.is_authorized():
            raise ValidationError(
                f"Instructor '{instance.full_name}' has status '{instance.status}'. "
                "Only approved instructors may be assigned to teach subjects."
            )
    else:
        # `instance` is a Subject; `pk_set` are InstructorProfile PKs
        non_approved = model.objects.filter(pk__in=pk_set).exclude(status='APPROVED')
        if non_approved.exists():
            names = ', '.join(f"{inst.full_name} ({inst.status})" for inst in non_approved)
            raise ValidationError(
                f"Only approved instructors may be assigned to teach a subject. "
                f"Non-approved instructor(s): {names}."
            )


m2m_changed.connect(_validate_subject_instructors_m2m, sender=Subject.instructors.through)


class Quiz(models.Model):
    title = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    time_limit_minutes = models.IntegerField(default=15)
    deadline = models.DateTimeField()
    access_pin = models.CharField(max_length=6)
    created_by = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name='created_quizzes'
    )
    created_at = models.DateTimeField(auto_now_add=True)

    # Academic structure relationships
    subject = models.ForeignKey(
        Subject,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='quizzes',
    )
    sections = models.ManyToManyField(
        Section,
        related_name='quizzes',
        blank=True,
    )

    # Master additions for examination control & results release
    passing_percentage = models.FloatField(
        default=50.0,
        help_text="Passing grade percentage (0.0 to 100.0)"
    )
    is_active = models.BooleanField(
        default=True,
        help_text="Inactive quizzes cannot be seen or attempted by students"
    )
    results_released = models.BooleanField(
        default=False,
        help_text="When true, students can view their scores, submitted answers, and correct answers"
    )

    def check_student_access(self, user):
        """
        Evaluates server-side academic access control for a Student user.
        Returns (is_allowed: bool, denial_reason: str | None).

        Rules:
        1. Quiz must be active (`self.is_active` is True).
        2. If `self.subject_id` is set:
           - `self.subject.is_active` must be True.
           - Student must have a `StudentProfile` and be enrolled in `self.subject`.
           If `self.subject_id` is None: unrestricted by subject.
        3. If `self.sections.exists()` is True:
           - Student must have a `StudentProfile` with an active `section`
             that is among `self.sections.filter(is_active=True)`.
           If `self.sections` is empty: unrestricted by section.
        """
        if not self.is_active:
            return False, "This quiz is currently inactive."

        has_subject_restriction = self.subject_id is not None
        assigned_sections_qs = self.sections.all()
        has_section_restriction = assigned_sections_qs.exists()

        if not has_subject_restriction and not has_section_restriction:
            return True, None

        try:
            student_profile = user.student_profile
        except (AttributeError, StudentProfile.DoesNotExist):
            student_profile = None

        if student_profile is None:
            return False, "A valid student academic profile is required to access this restricted quiz."

        if has_subject_restriction:
            if not self.subject or not self.subject.is_active:
                return False, "The subject for this quiz is currently inactive."
            if not student_profile.enrolled_subjects.filter(pk=self.subject_id, is_active=True).exists():
                return (
                    False,
                    f"Access denied: You are not enrolled in the subject '{self.subject.code} - {self.subject.name}'.",
                )

        if has_section_restriction:
            if not student_profile.section_id or not student_profile.section:
                return False, "Access denied: You are not assigned to a section required for this quiz."
            if not student_profile.section.is_active:
                return False, f"Access denied: Your assigned section '{student_profile.section}' is currently inactive."
            if not assigned_sections_qs.filter(pk=student_profile.section_id, is_active=True).exists():
                return (
                    False,
                    f"Access denied: This quiz is not assigned to your section ({student_profile.section}).",
                )

        return True, None

    def is_student_eligible(self, user):
        allowed, _ = self.check_student_access(user)
        return allowed

    def __str__(self):
        return self.title


class Question(models.Model):
    QUESTION_TYPES = (
        ('MCQ', 'Multiple Choice'),
        ('TF', 'True/False'),
        ('ID', 'Identification'),
    )

    quiz = models.ForeignKey(
        Quiz,
        on_delete=models.CASCADE,
        related_name='questions'
    )
    question_text = models.TextField()
    question_type = models.CharField(
        max_length=3,
        choices=QUESTION_TYPES,
        default='MCQ'
    )
    option_a = models.CharField(max_length=200, blank=True, null=True)
    option_b = models.CharField(max_length=200, blank=True, null=True)
    option_c = models.CharField(max_length=200, blank=True, null=True)
    option_d = models.CharField(max_length=200, blank=True, null=True)
    correct_answer = models.CharField(max_length=200)

    def __str__(self):
        return f"{self.quiz.title} - {self.question_text[:30]}"


class QuizSubmission(models.Model):
    student = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name='submissions'
    )
    quiz = models.ForeignKey(
        Quiz,
        on_delete=models.CASCADE,
        related_name='submissions'
    )
    score = models.FloatField()
    percentage = models.FloatField()
    dsa_signature = models.TextField()
    answers = models.JSONField(default=dict, blank=True)

    # Version 1: Legacy signatures (student, quiz, score, percentage, timestamp)
    # Version 2: Enhanced signatures including canonical submitted answers JSON
    signature_version = models.PositiveSmallIntegerField(default=1)

    submitted_at = models.DateTimeField(auto_now_add=True)

    @property
    def is_passed(self):
        pass_pct = self.quiz.passing_percentage if self.quiz else 50.0
        return self.percentage >= pass_pct

    def __str__(self):
        return f"{self.student.username} - {self.quiz.title}"


class ActiveSession(models.Model):
    """
    Enforces Single Active Session Protection across Students and Instructors.
    Tracks the single valid session key and inactivity timestamp.
    """
    user = models.OneToOneField(
        User,
        on_delete=models.CASCADE,
        related_name='active_session'
    )
    session_key = models.CharField(max_length=40, db_index=True)
    device_id = models.CharField(max_length=64, blank=True, default='', db_index=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    last_activity = models.DateTimeField(default=timezone.now)
    created_at = models.DateTimeField(auto_now_add=True)

    def is_expired(self, timeout_minutes=None, timeout_seconds=None):
        if timeout_seconds is None:
            if timeout_minutes is not None:
                try:
                    timeout_seconds = max(0, int(timeout_minutes) * 60)
                except (TypeError, ValueError):
                    timeout_seconds = get_session_inactivity_timeout_seconds()
            else:
                timeout_seconds = get_session_inactivity_timeout_seconds()
        else:
            try:
                timeout_seconds = max(0, int(timeout_seconds))
            except (TypeError, ValueError):
                timeout_seconds = get_session_inactivity_timeout_seconds()
        return timezone.now() - self.last_activity > datetime.timedelta(seconds=timeout_seconds)

    def __str__(self):
        return f"ActiveSession: {self.user.username} ({self.session_key})"


class DeviceAuthorizationRequest(models.Model):
    """
    Manages mutual two-device authentication authorization requests.
    When a user attempts to log in from Device B while Device A has an active session:
    - Device B creates a pending request with a 1-minute expiration window.
    - Device A (the currently active session) receives an on-screen authorization prompt.
    - If Device A approves within 1 minute, Device B is authenticated, and Device A is terminated.
    - If denied or expired, Device A remains active and Device B remains unauthenticated.
    """
    STATUS_CHOICES = (
        ('PENDING', 'Pending Approval'),
        ('APPROVED', 'Approved'),
        ('DENIED', 'Denied'),
        ('EXPIRED', 'Expired'),
    )

    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name='device_auth_requests'
    )
    requesting_session_key = models.CharField(max_length=64, db_index=True)
    requesting_device_id = models.CharField(max_length=64, blank=True, default='', db_index=True)
    authorized_device_id = models.CharField(max_length=64, blank=True, default='')
    requesting_ip = models.GenericIPAddressField(null=True, blank=True)
    requesting_user_agent = models.CharField(max_length=255, blank=True, default='')
    status = models.CharField(
        max_length=16,
        choices=STATUS_CHOICES,
        default='PENDING',
        db_index=True
    )
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(db_index=True)
    resolved_at = models.DateTimeField(null=True, blank=True)
    resolved_by_session_key = models.CharField(max_length=64, blank=True, null=True)

    def is_expired(self):
        return timezone.now() >= self.expires_at

    def check_expiration(self):
        if self.status == 'PENDING' and self.is_expired():
            self.status = 'EXPIRED'
            self.resolved_at = timezone.now()
            self.save(update_fields=['status', 'resolved_at'])
            return True
        return False

    def __str__(self):
        return f"AuthRequest #{self.id}: {self.user.username} from {self.requesting_ip} [{self.status}]"


class QuizAttempt(models.Model):
    """
    Manages in-progress examination sessions to preserve state across page refreshes,
    enforce sequential question locking, preserve the examination countdown timer,
    and guarantee stable question randomization throughout the attempt.
    """
    student = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name='quiz_attempts'
    )
    quiz = models.ForeignKey(
        Quiz,
        on_delete=models.CASCADE,
        related_name='attempts'
    )
    started_at = models.DateTimeField(default=timezone.now)
    deadline = models.DateTimeField()
    question_order = models.JSONField(
        default=list,
        blank=True,
        help_text="Stable randomized order of question IDs for this attempt"
    )
    saved_answers = models.JSONField(
        default=dict,
        blank=True,
        help_text="Saved student answers mapped by str(question_id)"
    )
    locked_question_ids = models.JSONField(
        default=list,
        blank=True,
        help_text="Question IDs that have been locked and can no longer be modified"
    )
    current_question_index = models.PositiveIntegerField(default=0)
    is_completed = models.BooleanField(default=False)

    MAX_ID_ANSWER_LENGTH = 200

    class Meta:
        unique_together = ('student', 'quiz')

    def save_answers_from_post(self, post_data):
        """
        Validates and saves non-locked question answers from POST/mapping data
        into saved_answers while enforcing server-side sequential progression
        and automatic locking of earlier answered questions.
        """
        if self.is_completed:
            raise ValidationError("Cannot modify answers for a completed quiz attempt.")

        now = timezone.now()
        if self.quiz and self.quiz.deadline and now > self.quiz.deadline:
            raise ValidationError("Cannot modify answers after the quiz deadline has passed.")
        if self.deadline and now > self.deadline:
            raise ValidationError("Cannot modify answers after the attempt deadline has passed.")

        if not isinstance(post_data, Mapping):
            raise ValidationError("Submitted answers must be provided as a mapping.")

        questions = list(self.quiz.questions.all())
        questions_by_id = {str(q.id): q for q in questions}
        ordered_qids = [
            str(qid) for qid in (self.question_order or [])
            if str(qid) in questions_by_id
        ]
        for q in questions:
            qid_str = str(q.id)
            if qid_str not in ordered_qids:
                ordered_qids.append(qid_str)

        locked_list = [
            str(qid) for qid in (self.locked_question_ids or [])
            if str(qid) in questions_by_id
        ]
        locked_set = set(locked_list)
        answers = dict(self.saved_answers or {})
        prior_non_empty = {
            qid for qid in ordered_qids
            if str(answers.get(qid, '')).strip() != ''
        }

        # 1. Validate all incoming question_<id> values for unlocked questions first
        validated_inputs = {}
        for q in questions:
            qid_str = str(q.id)
            field_name = f"question_{q.id}"
            if field_name not in post_data or qid_str in locked_set:
                continue

            raw_val = post_data.get(field_name)
            if not isinstance(raw_val, str):
                raise ValidationError(f"Malformed answer value for question {q.id}.")
            if '\x00' in raw_val:
                raise ValidationError(f"Invalid control character in answer for question {q.id}.")

            val = raw_val.strip()
            if q.question_type == 'MCQ':
                if val != '':
                    val = val.upper()
                    if val not in ('A', 'B', 'C', 'D'):
                        raise ValidationError(f"Invalid multiple-choice option for question {q.id}.")
            elif q.question_type == 'TF':
                if val != '':
                    val = val.capitalize()
                    if val not in ('True', 'False'):
                        raise ValidationError(f"Invalid True/False answer for question {q.id}.")
            elif q.question_type == 'ID':
                if len(val) > self.MAX_ID_ANSWER_LENGTH:
                    raise ValidationError(
                        f"Identification answer for question {q.id} exceeds {self.MAX_ID_ANSWER_LENGTH} characters."
                    )

            validated_inputs[qid_str] = val

        # 2. Parse optional client-supplied lock hints (restricted to valid quiz question IDs)
        requested_lock_set = set()
        for lock_key in ('lock_question_ids', 'lock_question_id'):
            if hasattr(post_data, 'getlist'):
                raw_items = post_data.getlist(lock_key)
            elif lock_key in post_data:
                raw_lock_val = post_data.get(lock_key)
                if isinstance(raw_lock_val, (list, tuple, set)):
                    raw_items = list(raw_lock_val)
                elif raw_lock_val is not None:
                    raw_items = [raw_lock_val]
                else:
                    raw_items = []
            else:
                raw_items = []

            for item in raw_items:
                for token in str(item).split(','):
                    token = token.strip()
                    if token and token in questions_by_id:
                        requested_lock_set.add(token)

        # 3. Determine authoritative sequential progression frontier (first unanswered question)
        first_unanswered_idx = len(ordered_qids)
        for idx, qid in enumerate(ordered_qids):
            has_prior = (qid in prior_non_empty) or (qid in locked_set)
            has_new = (validated_inputs.get(qid, '') != '')
            if not has_prior and not has_new:
                first_unanswered_idx = idx
                break

        # 4. Apply server-derived locking BEFORE conflicting updates (F-01 & F-03),
        #    and ignore out-of-order submissions beyond first_unanswered_idx.
        pending_updates = {}
        newly_locked = []

        def _lock_question(qid_str):
            if qid_str not in locked_set:
                locked_list.append(qid_str)
                locked_set.add(qid_str)
                newly_locked.append(qid_str)

        for idx in range(first_unanswered_idx):
            qid = ordered_qids[idx]
            if qid in locked_set:
                continue

            should_lock = (
                idx < first_unanswered_idx - 1
                or idx < self.current_question_index
                or qid in requested_lock_set
                or any(
                    ordered_qids[later_idx] in requested_lock_set
                    for later_idx in range(idx + 1, first_unanswered_idx)
                )
            )

            if should_lock and qid in prior_non_empty:
                # F-03: Preserve existing non-empty saved answer when locking; ignore same-request mutation
                _lock_question(qid)
                continue

            if qid in validated_inputs:
                new_val = validated_inputs[qid]
                if new_val != '' or qid not in prior_non_empty:
                    if answers.get(qid) != new_val:
                        pending_updates[qid] = new_val
                        answers[qid] = new_val

            if should_lock and str(answers.get(qid, '')).strip() != '':
                _lock_question(qid)

        # Allow harmless empty-string initialization on the current frontier question if not yet in answers
        if first_unanswered_idx < len(ordered_qids):
            frontier_qid = ordered_qids[first_unanswered_idx]
            if (
                frontier_qid not in locked_set
                and frontier_qid not in prior_non_empty
                and frontier_qid in validated_inputs
                and validated_inputs[frontier_qid] == ''
                and answers.get(frontier_qid) != ''
            ):
                pending_updates[frontier_qid] = ''
                answers[frontier_qid] = ''

        # 5. Consistently recalculate current_question_index from question_order and locked state (F-07)
        if ordered_qids:
            highest_locked_pos = max(
                (idx for idx, qid in enumerate(ordered_qids) if qid in locked_set),
                default=-1,
            )
            if highest_locked_pos >= 0:
                new_index = min(highest_locked_pos + 1, max(0, len(ordered_qids) - 1))
            else:
                new_index = 0
        else:
            new_index = 0

        update_fields = []
        if pending_updates:
            self.saved_answers = answers
            update_fields.append('saved_answers')
        if newly_locked or locked_list != [str(qid) for qid in (self.locked_question_ids or [])]:
            self.locked_question_ids = locked_list
            update_fields.append('locked_question_ids')
        if new_index != self.current_question_index:
            self.current_question_index = new_index
            update_fields.append('current_question_index')

        if update_fields:
            self.save(update_fields=update_fields)
            return True
        return False

    def __str__(self):
        return f"Attempt: {self.student.username} on {self.quiz.title} (Completed: {self.is_completed})"


class SecurityLog(models.Model):
    username_attempted = models.CharField(max_length=150)
    ip_address = models.GenericIPAddressField()
    timestamp = models.DateTimeField(auto_now_add=True)
    is_success = models.BooleanField(default=False)
    action = models.CharField(
        max_length=50,
        default='LOGIN',
        help_text="Specific security event action (e.g. LOGIN_SUCCESS, BLOCKED_CONCURRENT_LOGIN, LOGOUT)"
    )

    def __str__(self):
        return f"{self.username_attempted} - {self.action} ({self.timestamp})"


class AuditLog(models.Model):
    """
    Centralized security and operational audit trail.
    Tracks authentication, quiz management, examination lifecycle, and cryptographic verification.
    """
    ACTION_CHOICES = (
        # Authentication & Session Lifecycle
        ('LOGIN_SUCCESS', 'Login Success'),
        ('LOGIN_FAILED', 'Login Failed'),
        ('LOGOUT', 'Logout'),
        ('SESSION_CREATED', 'Session Created'),
        ('SESSION_EXPIRED', 'Session Inactivity Expired'),
        ('SESSION_REVOKED', 'Session Revoked'),
        ('SESSION_LOGOUT', 'Session Logout'),
        ('CONCURRENT_LOGIN_BLOCKED', 'Concurrent Login Blocked'),
        ('DEVICE_SWITCH_CONFIRMED', 'Device Switch Confirmed'),
        ('DEVICE_SWITCH_CANCELLED', 'Device Switch Cancelled'),
        ('DEVICE_AUTH_REQUESTED', 'Device Authorization Requested'),
        ('DEVICE_AUTHORIZATION_REQUESTED', 'Device Authorization Requested'),
        ('DEVICE_AUTH_APPROVED', 'Device Authorization Approved'),
        ('DEVICE_AUTHORIZATION_APPROVED', 'Device Authorization Approved'),
        ('DEVICE_AUTH_DENIED', 'Device Authorization Denied'),
        ('DEVICE_AUTHORIZATION_DENIED', 'Device Authorization Denied'),
        ('DEVICE_AUTH_EXPIRED', 'Device Authorization Expired'),
        ('DEVICE_AUTHORIZATION_EXPIRED', 'Device Authorization Expired'),
        ('DEVICE_AUTHORIZATION_TRANSFERRED', 'Device Authorization Transferred'),
        # Quiz Management
        ('QUIZ_CREATED', 'Quiz Created'),
        ('QUIZ_EDITED', 'Quiz Edited'),
        ('QUIZ_STATUS_TOGGLED', 'Quiz Status Toggled'),
        ('RESULTS_RELEASED', 'Results Released'),
        ('RESULTS_HIDDEN', 'Results Hidden'),
        ('RESULTS_EXPORTED', 'Results Exported'),
        # Examination
        ('PIN_VERIFY_SUCCESS', 'PIN Verification Success'),
        ('PIN_VERIFY_FAILED', 'PIN Verification Failed'),
        ('EXAM_ATTEMPT_STARTED', 'Exam Attempt Started'),
        ('EXAM_ATTEMPT_RESUMED', 'Exam Attempt Resumed'),
        ('ANSWER_SAVED_LOCKED', 'Answer Saved and Locked'),
        ('EXAM_SUBMITTED', 'Exam Submitted'),
        ('EXAM_TIMEOUT_SUBMITTED', 'Exam Auto-Submitted on Timeout'),
        ('UNAUTHORIZED_ACCESS_ATTEMPT', 'Unauthorized Access Attempt'),
        # Cryptography
        ('DSA_SIGNATURE_GENERATED', 'DSA Signature Generated'),
        ('DSA_VERIFY_SUCCESS', 'DSA Verification Success'),
        ('DSA_VERIFY_FAILED', 'DSA Verification Failed (Tamper Alert)'),
        # Instructor Account Lifecycle
        ('INSTRUCTOR_REGISTERED', 'Instructor Registered (Pending Approval)'),
        ('INSTRUCTOR_APPROVED', 'Instructor Approved'),
        ('INSTRUCTOR_REJECTED', 'Instructor Registration Rejected'),
        # Administrator Bootstrap & Governance
        ('ADMIN_CREATED', 'Administrator Account Created'),
    )

    actor = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='audit_records'
    )
    actor_username = models.CharField(max_length=150)
    action = models.CharField(max_length=64, choices=ACTION_CHOICES)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    device_id = models.CharField(max_length=64, blank=True, default='')
    timestamp = models.DateTimeField(auto_now_add=True)
    quiz = models.ForeignKey(
        Quiz,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='audit_records'
    )
    submission = models.ForeignKey(
        QuizSubmission,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='audit_records'
    )
    status = models.CharField(max_length=20, default='SUCCESS')
    details = models.TextField(blank=True)

    def __str__(self):
        return f"[{self.timestamp}] {self.actor_username} - {self.action} ({self.status})"
