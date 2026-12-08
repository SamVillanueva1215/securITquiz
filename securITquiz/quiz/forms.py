import secrets
import string
from django import forms
from django.utils import timezone
from django.contrib.auth.models import User, Group
from django.contrib.auth.forms import UserCreationForm, AuthenticationForm
from django.db import transaction

from .models import Section, Subject, StudentProfile, InstructorProfile, Quiz, Question


UA_EMAIL_DOMAIN = "ua.edu.ph"
UA_STUDENT_LOCAL_SUFFIX = ".student"


def _split_and_normalize_email(email):
    """
    Validates single-@ structure and returns (trimmed_email, lower_local_part, lower_domain).
    """
    cleaned = (email or "").strip()
    normalized = cleaned.lower()
    if normalized.count("@") != 1:
        raise forms.ValidationError("Enter a valid university email address.")
    local_part, domain = normalized.split("@", 1)
    if not local_part or not domain:
        raise forms.ValidationError("Enter a valid university email address.")
    return cleaned, local_part, domain


class EmailOrUsernameAuthenticationForm(AuthenticationForm):
    """
    Login form allowing students and instructors to log in using
    either their username or university email address.
    """
    username = forms.CharField(
        label="Username or Email",
        widget=forms.TextInput(
            attrs={
                "placeholder": "Enter username or email",
                "autofocus": True,
                "class": "form-control",
            }
        )
    )
    password = forms.CharField(
        label="Password",
        widget=forms.PasswordInput(
            attrs={
                "placeholder": "Enter password",
                "class": "form-control",
            }
        )
    )


class StudentRegistrationForm(UserCreationForm):

    full_name = forms.CharField(
        max_length=200,
        label="Full Name"
    )

    student_id = forms.CharField(
        max_length=50,
        label="Student ID"
    )

    email = forms.EmailField(
        label="University Email",
        widget=forms.EmailInput(attrs={
            'placeholder': 'Enter your .student@ua.edu.ph email',
        })
    )

    section = forms.ModelChoiceField(
        queryset=Section.objects.none(),
        label="Section",
        required=True,
        empty_label="Select your section",
        error_messages={
            "required": "Please select your section.",
            "invalid_choice": "Please select a valid, active section.",
        },
    )

    class Meta:
        model = User
        fields = (
            "full_name",
            "student_id",
            "email",
            "section",
            "username",
        )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        active_sections = Section.objects.filter(
            is_active=True
        ).order_by("name", "academic_year")
        self.fields["section"].queryset = active_sections
        self.has_active_sections = active_sections.exists()
        for field_name, field in self.fields.items():
            css_class = "form-select" if field_name == "section" else "form-control"
            field.widget.attrs["class"] = css_class
        if not self.has_active_sections:
            self.fields["section"].empty_label = "No available sections"
            self.fields["section"].widget.attrs["disabled"] = "disabled"

    def clean_email(self):
        email, local_part, domain = _split_and_normalize_email(
            self.cleaned_data.get("email")
        )
        prefix = (
            local_part[:-len(UA_STUDENT_LOCAL_SUFFIX)]
            if local_part.endswith(UA_STUDENT_LOCAL_SUFFIX)
            else ""
        )
        if (
            domain != UA_EMAIL_DOMAIN
            or not local_part.endswith(UA_STUDENT_LOCAL_SUFFIX)
            or not prefix
            or prefix.startswith(".")
            or prefix.endswith(".")
        ):
            raise forms.ValidationError(
                "Students must register with an official UA student email ending in .student@ua.edu.ph."
            )

        if User.objects.filter(email__iexact=email).exists():
            raise forms.ValidationError(
                "This email address is already registered."
            )

        return email

    def clean_student_id(self):
        student_id = self.cleaned_data.get("student_id")

        if StudentProfile.objects.filter(student_id=student_id).exists():
            raise forms.ValidationError(
                "This Student ID is already registered."
            )

        return student_id

    def clean_section(self):
        section = self.cleaned_data.get("section")

        if section is None or not Section.objects.filter(pk=section.pk, is_active=True).exists():
            raise forms.ValidationError(
                "Please select a valid, active section."
            )

        return section

    def clean(self):
        cleaned_data = super().clean()

        if not self.has_active_sections:
            raise forms.ValidationError(
                "Registration is temporarily unavailable because there are no available sections."
            )

        return cleaned_data

    @transaction.atomic
    def save(self, commit=True):
        selected_section = self.cleaned_data.get("section")
        active_section = (
            Section.objects.filter(pk=selected_section.pk, is_active=True).first()
            if selected_section is not None
            else None
        )
        if active_section is None:
            raise forms.ValidationError(
                "The selected section is no longer available. Please select an active section."
            )

        user = super().save(commit=False)

        user.email = self.cleaned_data["email"]
        user.is_staff = False
        user.is_superuser = False

        if commit:
            user.save()

            StudentProfile.objects.create(
                user=user,
                full_name=self.cleaned_data["full_name"],
                student_id=self.cleaned_data["student_id"],
                section=active_section,
            )

            student_group, created = Group.objects.get_or_create(
                name="Student"
            )

            user.groups.add(student_group)

        return user


class InstructorRegistrationForm(UserCreationForm):
    """
    Public registration form for academic instructors.
    Enforces official @ua.edu.ph instructor email addresses (excluding student
    .student@ua.edu.ph addresses), assigns the Instructor role, and initializes
    an APPROVED InstructorProfile for immediate dashboard access.
    """
    full_name = forms.CharField(
        max_length=200,
        label="Full Name",
        widget=forms.TextInput(attrs={
            'placeholder': 'Enter your full name',
            'class': 'form-control',
        })
    )

    email = forms.EmailField(
        label="University Email",
        widget=forms.EmailInput(attrs={
            'placeholder': 'Enter your @ua.edu.ph instructor email',
            'class': 'form-control',
        })
    )

    class Meta:
        model = User
        fields = (
            "full_name",
            "email",
            "username",
        )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            field.widget.attrs.setdefault('class', 'form-control')

    def clean_email(self):
        email, local_part, domain = _split_and_normalize_email(
            self.cleaned_data.get("email")
        )
        if domain != UA_EMAIL_DOMAIN:
            raise forms.ValidationError(
                "Instructors must register with an official @ua.edu.ph university email address."
            )

        if local_part.endswith(UA_STUDENT_LOCAL_SUFFIX):
            raise forms.ValidationError(
                "Student email addresses (.student@ua.edu.ph) cannot be used for instructor registration."
            )

        if User.objects.filter(email__iexact=email).exists():
            raise forms.ValidationError(
                "This email address is already registered."
            )

        return email

    @transaction.atomic
    def save(self, commit=True):
        user = super().save(commit=False)

        user.email = self.cleaned_data["email"]
        full_name = self.cleaned_data["full_name"].strip()
        names = full_name.split()
        user.first_name = names[0] if names else ""
        user.last_name = " ".join(names[1:]) if len(names) > 1 else ""
        user.is_staff = False
        user.is_superuser = False

        if commit:
            user.save()

            InstructorProfile.objects.create(
                user=user,
                full_name=full_name,
                status="APPROVED"
            )

            instructor_group, _ = Group.objects.get_or_create(
                name="Instructor"
            )

            user.groups.add(instructor_group)

        return user


def generate_secure_pin(length=6):
    """
    Generates a cryptographically secure 6-character alphanumeric PIN
    using Python's secrets module and guarantees uniqueness against existing quizzes.
    """
    alphabet = string.ascii_uppercase + string.digits
    for _ in range(100):
        pin = ''.join(secrets.choice(alphabet) for _ in range(length))
        if not Quiz.objects.filter(access_pin=pin).exists():
            return pin
    return pin


class QuizForm(forms.ModelForm):
    subject = forms.ModelChoiceField(
        queryset=Subject.objects.filter(is_active=True).order_by('code', 'name'),
        required=False,
        empty_label="— Unrestricted (All Subjects) —",
        widget=forms.Select(attrs={
            'class': 'form-select',
        }),
    )
    sections = forms.ModelMultipleChoiceField(
        queryset=Section.objects.filter(is_active=True).order_by('name', 'academic_year'),
        required=False,
        widget=forms.CheckboxSelectMultiple(attrs={
            'class': 'form-check-list',
        }),
    )
    passing_percentage = forms.FloatField(
        required=False,
        initial=50.0,
        widget=forms.NumberInput(attrs={
            'min': 0,
            'max': 100,
            'step': 1,
            'placeholder': '50',
            'class': 'form-control',
        })
    )

    class Meta:
        model = Quiz
        fields = [
            'title',
            'description',
            'subject',
            'sections',
            'time_limit_minutes',
            'deadline',
            'access_pin',
            'passing_percentage',
            'is_active',
        ]
        widgets = {
            'title': forms.TextInput(attrs={
                'placeholder': 'e.g. Midterm Cryptography Exam',
                'class': 'form-control',
            }),
            'description': forms.Textarea(attrs={
                'rows': 3,
                'placeholder': 'Provide instructions, syllabus coverage, or rules for this quiz...',
                'class': 'form-control',
            }),
            'time_limit_minutes': forms.NumberInput(attrs={
                'min': 1,
                'placeholder': '15',
                'class': 'form-control',
            }),
            'deadline': forms.DateTimeInput(attrs={
                'type': 'datetime-local',
                'class': 'form-control',
            }),
            'access_pin': forms.TextInput(attrs={
                'maxlength': 6,
                'placeholder': '6-character PIN',
                'class': 'form-control form-control--pin',
            }),
            'passing_percentage': forms.NumberInput(attrs={
                'min': 0,
                'max': 100,
                'step': 1,
                'placeholder': '50',
                'class': 'form-control',
            }),
            'is_active': forms.CheckboxInput(attrs={
                'class': 'form-check-input',
            }),
        }

    def __init__(self, *args, instructor=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.instructor = instructor
        self.instructor_profile = None

        if instructor is not None:
            if isinstance(instructor, InstructorProfile):
                self.instructor_profile = instructor
            else:
                try:
                    self.instructor_profile = instructor.instructor_profile
                except (AttributeError, InstructorProfile.DoesNotExist):
                    self.instructor_profile = None

            if self.instructor_profile is not None and self.instructor_profile.is_authorized():
                assigned_subjects = Subject.objects.filter(
                    is_active=True,
                    instructors=self.instructor_profile,
                ).order_by('code', 'name')
                self.fields['subject'].queryset = assigned_subjects
            else:
                assigned_subjects = Subject.objects.none()
                self.fields['subject'].queryset = assigned_subjects

            if assigned_subjects.exists():
                self.fields['sections'].queryset = Section.objects.filter(
                    is_active=True
                ).order_by('name', 'academic_year')
            elif self.instance and self.instance.pk and self.instance.subject_id is None:
                # Preserve only existing active sections already attached to a legacy
                # subject-less quiz without exposing arbitrary sections.
                self.fields['sections'].queryset = self.instance.sections.filter(
                    is_active=True
                ).order_by('name', 'academic_year')
            else:
                self.fields['sections'].queryset = Section.objects.none()
        else:
            self.fields['subject'].queryset = Subject.objects.filter(
                is_active=True
            ).order_by('code', 'name')
            self.fields['sections'].queryset = Section.objects.filter(
                is_active=True
            ).order_by('name', 'academic_year')

    def clean_subject(self):
        subject = self.cleaned_data.get('subject')
        if subject is not None:
            if not subject.is_active:
                raise forms.ValidationError("The selected subject is not active.")
            if self.instructor is not None:
                if (
                    self.instructor_profile is None
                    or not self.instructor_profile.is_authorized()
                    or not subject.instructors.filter(
                        pk=self.instructor_profile.pk,
                        status__in=InstructorProfile.AUTHORIZED_STATUSES,
                    ).exists()
                ):
                    raise forms.ValidationError(
                        "You are not authorized to create or modify quizzes for this subject."
                    )
        return subject

    def clean_sections(self):
        sections = self.cleaned_data.get('sections')
        if sections:
            inactive = [sec for sec in sections if not sec.is_active]
            if inactive:
                raise forms.ValidationError("One or more selected sections are inactive.")
        return sections

    def clean_access_pin(self):
        access_pin = self.cleaned_data.get('access_pin', '').strip().upper()
        if len(access_pin) != 6 or not access_pin.isalnum():
            raise forms.ValidationError("Access PIN must be exactly 6 alphanumeric characters.")

        # Ensure uniqueness against existing quizzes
        query = Quiz.objects.filter(access_pin=access_pin)
        if self.instance and self.instance.pk:
            query = query.exclude(pk=self.instance.pk)
        if query.exists():
            raise forms.ValidationError(
                f"The access PIN '{access_pin}' is already in use by another quiz. "
                "Please choose or generate a unique PIN."
            )
        return access_pin

    def clean_deadline(self):
        deadline = self.cleaned_data.get('deadline')
        if deadline:
            if self.instance and self.instance.pk and self.instance.deadline == deadline:
                return deadline
            if deadline <= timezone.now():
                raise forms.ValidationError("The deadline must be set to a future date and time.")
        return deadline

    def clean_time_limit_minutes(self):
        time_limit = self.cleaned_data.get('time_limit_minutes')
        if time_limit is None or time_limit < 1:
            raise forms.ValidationError("Time limit must be at least 1 minute.")
        return time_limit

    def clean_passing_percentage(self):
        pct = self.cleaned_data.get('passing_percentage')
        if pct is None:
            if self.instance and self.instance.pk and getattr(self.instance, 'passing_percentage', None) is not None:
                return self.instance.passing_percentage
            return 50.0
        if pct < 0.0 or pct > 100.0:
            raise forms.ValidationError("Passing percentage must be between 0 and 100.")
        return pct

    def clean(self):
        cleaned_data = super().clean()
        is_active = cleaned_data.get('is_active')
        subject = cleaned_data.get('subject')
        sections = cleaned_data.get('sections')
        submitted_section_ids = (
            set(sections.values_list('pk', flat=True))
            if sections is not None
            else set()
        )

        if is_active and 'subject' not in self.errors:
            if subject is None:
                # Grandfather only existing already-active legacy subject-less quizzes
                # when their original subject (None) and section scope remain completely unchanged.
                is_unchanged_legacy_active = False
                if (
                    'sections' not in self.errors
                    and self.instance
                    and self.instance.pk
                    and self.instance.is_active
                    and self.instance.subject_id is None
                ):
                    existing_section_ids = set(
                        self.instance.sections.values_list('pk', flat=True)
                    )
                    if submitted_section_ids == existing_section_ids:
                        is_unchanged_legacy_active = True

                if not is_unchanged_legacy_active:
                    raise forms.ValidationError(
                        "Published quizzes must be assigned to one of your active subjects. "
                        "Uncheck 'Quiz Active' to save as an inactive draft until an active subject is assigned."
                    )
            elif not subject.is_active:
                raise forms.ValidationError(
                    "Cannot publish a quiz for an inactive subject."
                )
            elif self.instructor is not None:
                if (
                    self.instructor_profile is None
                    or not self.instructor_profile.is_authorized()
                    or not subject.instructors.filter(
                        pk=self.instructor_profile.pk,
                        status__in=InstructorProfile.AUTHORIZED_STATUSES,
                    ).exists()
                ):
                    raise forms.ValidationError(
                        "You are not authorized to publish quizzes for the selected subject."
                    )

        return cleaned_data


class PinVerificationForm(forms.Form):
    """
    Form for students to enter the 6-character Access PIN before starting a quiz.
    """
    access_pin = forms.CharField(
        max_length=6,
        label="Quiz Access PIN",
        widget=forms.TextInput(attrs={
            'maxlength': 6,
            'placeholder': '6-CHARACTER PIN',
            'autofocus': True,
            'class': 'form-control form-control--pin form-control--pin-lg',
        })
    )

    def clean_access_pin(self):
        pin = self.cleaned_data.get('access_pin', '').strip().upper()
        if len(pin) != 6 or not pin.isalnum():
            raise forms.ValidationError("Access PIN must be exactly 6 alphanumeric characters.")
        return pin


def validate_questions_data(raw_questions):
    """
    Validates a list of question dictionaries:
    1. At least one question is required.
    2. Multiple Choice (MCQ):
       - Requires question_text.
       - Requires all four options (A, B, C, D).
       - Requires exactly one valid correct answer in ('A', 'B', 'C', 'D').
    3. True/False (TF):
       - Requires question_text.
       - Requires correct_answer in ('True', 'False').
       - Sets option_a='True', option_b='False', option_c=None, option_d=None.
    4. Identification (ID):
       - Requires question_text.
       - Requires non-empty correct_answer.
       - Sets option_a=None, option_b=None, option_c=None, option_d=None.
    Returns: (validated_questions_list, error_messages_list)
    """
    errors = []
    validated = []

    if not raw_questions or len(raw_questions) == 0:
        errors.append("At least one question is required before saving a quiz.")
        return [], errors

    for idx, q in enumerate(raw_questions, start=1):
        q_text = str(q.get('question_text', '')).strip()
        q_type = str(q.get('question_type', '')).strip().upper()

        if not q_text:
            errors.append(f"Question #{idx}: Question text cannot be empty.")
            continue

        if q_type not in ['MCQ', 'TF', 'ID']:
            errors.append(f"Question #{idx}: Invalid question type '{q_type}'. Must be Multiple Choice (MCQ), True/False (TF), or Identification (ID).")
            continue

        if q_type == 'MCQ':
            opt_a = str(q.get('option_a', '')).strip()
            opt_b = str(q.get('option_b', '')).strip()
            opt_c = str(q.get('option_c', '')).strip()
            opt_d = str(q.get('option_d', '')).strip()
            correct = str(q.get('correct_answer', '')).strip().upper()

            missing = []
            if not opt_a: missing.append("Option A")
            if not opt_b: missing.append("Option B")
            if not opt_c: missing.append("Option C")
            if not opt_d: missing.append("Option D")

            if missing:
                errors.append(f"Question #{idx} (MCQ): {', '.join(missing)} is required.")

            if correct not in ['A', 'B', 'C', 'D']:
                errors.append(f"Question #{idx} (MCQ): Exactly one correct answer must be selected (Option A, B, C, or D).")

            validated.append({
                'id': q.get('id'),
                'question_text': q_text,
                'question_type': 'MCQ',
                'option_a': opt_a,
                'option_b': opt_b,
                'option_c': opt_c,
                'option_d': opt_d,
                'correct_answer': correct
            })

        elif q_type == 'TF':
            raw_correct = str(q.get('correct_answer', '')).strip().capitalize()
            if raw_correct not in ['True', 'False']:
                errors.append(f"Question #{idx} (True/False): The correct answer must be either 'True' or 'False'.")

            validated.append({
                'id': q.get('id'),
                'question_text': q_text,
                'question_type': 'TF',
                'option_a': 'True',
                'option_b': 'False',
                'option_c': None,
                'option_d': None,
                'correct_answer': raw_correct
            })

        elif q_type == 'ID':
            raw_correct = str(q.get('correct_answer', '')).strip()
            if not raw_correct:
                errors.append(f"Question #{idx} (Identification): The correct answer is required.")

            validated.append({
                'id': q.get('id'),
                'question_text': q_text,
                'question_type': 'ID',
                'option_a': None,
                'option_b': None,
                'option_c': None,
                'option_d': None,
                'correct_answer': raw_correct
            })

    if errors:
        return [], errors

    return validated, []
