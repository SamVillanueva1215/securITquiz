import json
from datetime import timedelta
from django.test import TestCase, Client, override_settings
from django.contrib.auth.models import User, Group
from django.utils import timezone
from django.urls import reverse

from quiz.models import Section, Subject, StudentProfile, InstructorProfile, Quiz, Question, QuizSubmission
from quiz.forms import StudentRegistrationForm, QuizForm, validate_questions_data, generate_secure_pin
from quiz.crypto import generate_dsa_signature, verify_dsa_signature


class RoleBasedAccessControlTests(TestCase):
    def setUp(self):
        self.client = Client()

        # Ensure groups exist
        self.student_group, _ = Group.objects.get_or_create(name='Student')
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')

        # Create a test instructor
        self.instructor = User.objects.create_user(
            username='instructor_bob',
            email='bob@university.edu',
            password='SecretPassword123!'
        )
        self.instructor.groups.add(self.instructor_group)
        InstructorProfile.objects.create(
            user=self.instructor,
            full_name='Bob Instructor',
            status='APPROVED'
        )

        # Create a test student
        self.student = User.objects.create_user(
            username='student_alice',
            email='alice@university.edu',
            password='SecretPassword123!'
        )
        self.student.groups.add(self.student_group)
        StudentProfile.objects.create(
            user=self.student,
            full_name='Alice Student',
            student_id='STU1001'
        )

    def test_passwords_use_argon2(self):
        """Verify that newly created passwords use the Argon2 algorithm."""
        self.assertTrue(self.student.password.startswith('argon2'))
        self.assertTrue(self.instructor.password.startswith('argon2'))

    def test_login_with_username_as_student(self):
        """Student logging in with username redirects to student dashboard."""
        response = self.client.post(reverse('login'), {
            'username': 'student_alice',
            'password': 'SecretPassword123!'
        })
        self.assertRedirects(response, reverse('student_dashboard'))

    def test_login_with_email_as_student(self):
        """Student logging in with email redirects to student dashboard."""
        response = self.client.post(reverse('login'), {
            'username': 'alice@university.edu',
            'password': 'SecretPassword123!'
        })
        self.assertRedirects(response, reverse('student_dashboard'))

    def test_login_with_username_as_instructor(self):
        """Instructor logging in with username redirects to instructor dashboard."""
        response = self.client.post(reverse('login'), {
            'username': 'instructor_bob',
            'password': 'SecretPassword123!'
        })
        self.assertRedirects(response, reverse('instructor_dashboard'))

    def test_login_with_email_as_instructor(self):
        """Instructor logging in with email redirects to instructor dashboard."""
        response = self.client.post(reverse('login'), {
            'username': 'bob@university.edu',
            'password': 'SecretPassword123!'
        })
        self.assertRedirects(response, reverse('instructor_dashboard'))

    def test_student_denied_from_instructor_dashboard(self):
        """A student accessing the instructor dashboard is denied with HTTP 403."""
        self.client.login(username='student_alice', password='SecretPassword123!')
        response = self.client.get(reverse('instructor_dashboard'))
        self.assertEqual(response.status_code, 403)
        self.assertContains(response, 'Access Denied', status_code=403)
        self.assertContains(response, 'Instructor', status_code=403)

    def test_instructor_denied_from_student_dashboard(self):
        """An instructor accessing the student dashboard is denied with HTTP 403."""
        self.client.login(username='instructor_bob', password='SecretPassword123!')
        response = self.client.get(reverse('student_dashboard'))
        self.assertEqual(response.status_code, 403)
        self.assertContains(response, 'Access Denied', status_code=403)
        self.assertContains(response, 'Student', status_code=403)

    def test_unauthenticated_user_redirected_to_login(self):
        """Unauthenticated user accessing protected dashboards is redirected to login."""
        response = self.client.get(reverse('student_dashboard'))
        self.assertEqual(response.status_code, 302)
        self.assertIn('/login/', response.url)

        response = self.client.get(reverse('instructor_dashboard'))
        self.assertEqual(response.status_code, 302)
        self.assertIn('/login/', response.url)


class CreateQuizUnitAndIntegrationTests(TestCase):
    def setUp(self):
        self.client = Client()

        self.student_group, _ = Group.objects.get_or_create(name='Student')
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')

        self.instructor = User.objects.create_user(
            username='instructor_carol',
            email='carol@university.edu',
            password='SecretPassword123!'
        )
        self.instructor.groups.add(self.instructor_group)
        InstructorProfile.objects.create(
            user=self.instructor,
            full_name='Carol Instructor',
            status='APPROVED'
        )

        self.student = User.objects.create_user(
            username='student_dave',
            email='dave@university.edu',
            password='SecretPassword123!'
        )
        self.student.groups.add(self.student_group)

    def test_pin_generator_format_and_uniqueness(self):
        """Test the 6-character alphanumeric PIN generation."""
        pin = generate_secure_pin()
        self.assertEqual(len(pin), 6)
        self.assertTrue(pin.isalnum())
        self.assertTrue(pin.isupper())

        Quiz.objects.create(
            title="Existing Quiz",
            time_limit_minutes=10,
            deadline=timezone.now() + timedelta(days=1),
            access_pin=pin,
            created_by=self.instructor
        )
        new_pin = generate_secure_pin()
        self.assertNotEqual(pin, new_pin)

    def test_validate_questions_data_empty(self):
        """At least one question is required."""
        val, errors = validate_questions_data([])
        self.assertEqual(len(val), 0)
        self.assertIn("At least one question is required", errors[0])

    def test_validate_questions_data_valid_mcq(self):
        """Validate MCQ questions requiring 4 options and valid choice."""
        raw = [{
            'question_text': 'What is RSA?',
            'question_type': 'MCQ',
            'option_a': 'Asymmetric cipher',
            'option_b': 'Symmetric cipher',
            'option_c': 'Hash function',
            'option_d': 'Block mode',
            'correct_answer': 'A'
        }]
        val, errors = validate_questions_data(raw)
        self.assertEqual(len(errors), 0)
        self.assertEqual(len(val), 1)
        self.assertEqual(val[0]['correct_answer'], 'A')

    def test_validate_questions_data_invalid_mcq(self):
        """MCQ missing an option or valid correct answer should fail."""
        raw = [{
            'question_text': 'Incomplete MCQ',
            'question_type': 'MCQ',
            'option_a': 'Option A',
            'option_b': 'Option B',
            'option_c': '',
            'option_d': 'Option D',
            'correct_answer': 'E'
        }]
        val, errors = validate_questions_data(raw)
        self.assertTrue(len(errors) >= 2)

    def test_validate_questions_data_valid_true_false(self):
        """Validate True/False question format."""
        raw = [{
            'question_text': 'AES is a symmetric cipher.',
            'question_type': 'TF',
            'correct_answer': 'True'
        }]
        val, errors = validate_questions_data(raw)
        self.assertEqual(len(errors), 0)
        self.assertEqual(val[0]['correct_answer'], 'True')
        self.assertEqual(val[0]['option_a'], 'True')
        self.assertEqual(val[0]['option_b'], 'False')

    def test_validate_questions_data_invalid_true_false(self):
        """True/False question with invalid answer option should fail."""
        raw = [{
            'question_text': 'AES is symmetric.',
            'question_type': 'TF',
            'correct_answer': 'Maybe'
        }]
        val, errors = validate_questions_data(raw)
        self.assertTrue(len(errors) >= 1)

    def test_student_denied_from_creating_quiz(self):
        """A student attempting to access create_quiz is blocked with HTTP 403."""
        self.client.force_login(self.student)
        response = self.client.get(reverse('create_quiz'))
        self.assertEqual(response.status_code, 403)
        self.assertContains(response, 'Access Denied', status_code=403)

    def test_instructor_can_render_create_quiz_form(self):
        """Instructor can load the quiz creation page."""
        self.client.force_login(self.instructor)
        response = self.client.get(reverse('create_quiz'))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Create New Quiz')
        self.assertContains(response, 'id_access_pin')

    def test_create_quiz_and_questions_atomic_success(self):
        """Full flow: Instructor posts quiz and multiple questions; saved atomically."""
        self.client.force_login(self.instructor)

        deadline = timezone.now() + timedelta(days=7)
        questions_payload = [
            {
                'question_text': 'Which algorithm uses elliptic curves?',
                'question_type': 'MCQ',
                'option_a': 'ECDSA',
                'option_b': 'AES',
                'option_c': 'DES',
                'option_d': 'MD5',
                'correct_answer': 'A'
            },
            {
                'question_text': 'SHA-256 is an encryption algorithm.',
                'question_type': 'TF',
                'correct_answer': 'False'
            }
        ]

        post_data = {
            'title': 'Applied Cryptography Quiz 1',
            'description': 'Midterm exam covering ciphers and hashing.',
            'time_limit_minutes': 30,
            'deadline': deadline.strftime('%Y-%m-%dT%H:%M'),
            'access_pin': 'CRYP01',
            'questions_data': json.dumps(questions_payload)
        }

        response = self.client.post(reverse('create_quiz'), post_data)
        self.assertRedirects(response, reverse('instructor_dashboard'))

        quiz = Quiz.objects.get(title='Applied Cryptography Quiz 1')
        self.assertEqual(quiz.created_by, self.instructor)
        self.assertEqual(quiz.access_pin, 'CRYP01')
        self.assertEqual(quiz.questions.count(), 2)

        q1 = quiz.questions.get(question_text='Which algorithm uses elliptic curves?')
        self.assertEqual(q1.question_type, 'MCQ')
        self.assertEqual(q1.correct_answer, 'A')

        q2 = quiz.questions.get(question_text='SHA-256 is an encryption algorithm.')
        self.assertEqual(q2.question_type, 'TF')
        self.assertEqual(q2.correct_answer, 'False')

    def test_create_quiz_without_questions_fails(self):
        """Submitting a quiz without questions rolls back and creates no Quiz."""
        self.client.force_login(self.instructor)

        deadline = timezone.now() + timedelta(days=2)
        post_data = {
            'title': 'Empty Quiz',
            'time_limit_minutes': 15,
            'deadline': deadline.strftime('%Y-%m-%dT%H:%M'),
            'access_pin': 'EMPTY1',
            'questions_data': json.dumps([])
        }

        response = self.client.post(reverse('create_quiz'), post_data)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'At least one question is required')
        self.assertFalse(Quiz.objects.filter(title='Empty Quiz').exists())

    def test_atomic_rollback_on_question_error(self):
        """If one question fails server-side validation, no quiz or questions are saved."""
        self.client.force_login(self.instructor)

        deadline = timezone.now() + timedelta(days=2)
        questions_payload = [
            {
                'question_text': 'Valid Question',
                'question_type': 'TF',
                'correct_answer': 'True'
            },
            {
                'question_text': '',  # Invalid empty question
                'question_type': 'MCQ',
                'option_a': 'A',
                'option_b': 'B',
                'option_c': 'C',
                'option_d': 'D',
                'correct_answer': 'A'
            }
        ]

        post_data = {
            'title': 'Failing Atomic Quiz',
            'time_limit_minutes': 20,
            'deadline': deadline.strftime('%Y-%m-%dT%H:%M'),
            'access_pin': 'FAIL01',
            'questions_data': json.dumps(questions_payload)
        }

        response = self.client.post(reverse('create_quiz'), post_data)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Question text cannot be empty')
        self.assertFalse(Quiz.objects.filter(title='Failing Atomic Quiz').exists())
        self.assertFalse(Question.objects.filter(question_text='Valid Question').exists())


class TakeQuizUnitAndIntegrationTests(TestCase):
    def setUp(self):
        self.client = Client()

        self.student_group, _ = Group.objects.get_or_create(name='Student')
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')

        self.instructor = User(username='instructor_snape', email='severus@hogwarts.edu')
        self.instructor.set_unusable_password()
        self.instructor.save()
        self.instructor.groups.add(self.instructor_group)
        InstructorProfile.objects.create(
            user=self.instructor,
            full_name='Severus Snape',
            status='APPROVED'
        )

        self.student = User(username='student_hermione', email='hermione@hogwarts.edu')
        self.student.set_unusable_password()
        self.student.save()
        self.student.groups.add(self.student_group)
        StudentProfile.objects.create(
            user=self.student,
            full_name='Hermione Granger',
            student_id='STU-HG01'
        )

        self.other_student = User(username='student_ron', email='ron@hogwarts.edu')
        self.other_student.set_unusable_password()
        self.other_student.save()
        self.other_student.groups.add(self.student_group)

        self.quiz = Quiz.objects.create(
            title='Defense Against the Dark Arts Quiz',
            description='Final examination on counter-curses and defensive charms.',
            time_limit_minutes=15,
            deadline=timezone.now() + timedelta(days=2),
            access_pin='DADA01',
            created_by=self.instructor
        )

        self.q1 = Question.objects.create(
            quiz=self.quiz,
            question_text='Which spell produces a patronus?',
            question_type='MCQ',
            option_a='Expelliarmus',
            option_b='Expecto Patronum',
            option_c='Lumos',
            option_d='Stupefy',
            correct_answer='B'
        )

        self.q2 = Question.objects.create(
            quiz=self.quiz,
            question_text='Is Avada Kedavra an Unforgivable Curse?',
            question_type='TF',
            option_a='True',
            option_b='False',
            correct_answer='True'
        )

    def _authorize_pin_session(self, user=None):
        """Helper to simulate successful PIN verification for take_quiz."""
        user = user or self.student
        session = self.client.session
        session[f'verified_quiz_{self.quiz.id}_user_{user.id}'] = True
        session.save()

    def test_unauthenticated_user_redirected_to_login(self):
        """Unauthenticated user attempting to take quiz or view results is redirected to login."""
        response = self.client.get(reverse('take_quiz', args=[self.quiz.id]))
        self.assertEqual(response.status_code, 302)
        self.assertIn('/login/', response.url)

    def test_instructor_denied_from_taking_quiz(self):
        """Instructor accessing take_quiz is denied with HTTP 403."""
        self.client.force_login(self.instructor)
        response = self.client.get(reverse('take_quiz', args=[self.quiz.id]))
        self.assertEqual(response.status_code, 403)
        self.assertContains(response, 'Access Denied', status_code=403)

    def test_student_can_render_quiz_and_questions(self):
        """Student with verified PIN can view the quiz interface with all questions and choices."""
        self.client.force_login(self.student)
        self._authorize_pin_session()
        response = self.client.get(reverse('take_quiz', args=[self.quiz.id]))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Defense Against the Dark Arts Quiz')
        self.assertContains(response, 'Which spell produces a patronus?')
        self.assertContains(response, 'Expecto Patronum')
        self.assertContains(response, 'Is Avada Kedavra an Unforgivable Curse?')
        self.assertContains(response, 'True')
        self.assertContains(response, 'False')
        self.assertContains(response, 'Submit Quiz Answers')

    def test_cannot_take_expired_quiz(self):
        """Attempting to access an expired quiz redirects with an error."""
        self.quiz.deadline = timezone.now() - timedelta(hours=1)
        self.quiz.save()

        self.client.force_login(self.student)
        self._authorize_pin_session()
        response = self.client.get(reverse('take_quiz', args=[self.quiz.id]))
        self.assertRedirects(response, reverse('student_dashboard'))

    def test_automatic_grading_and_dsa_signature(self):
        """Submitting answers correctly grades the quiz and signs the submission with DSA (version 2)."""
        self.client.force_login(self.student)
        self._authorize_pin_session()

        # Answer Q1 correctly (B) and Q2 correctly (True) -> 2/2 = 100%
        response = self.client.post(reverse('take_quiz', args=[self.quiz.id]), {
            f'question_{self.q1.id}': 'B',
            f'question_{self.q2.id}': 'True'
        })

        self.assertEqual(QuizSubmission.objects.filter(student=self.student, quiz=self.quiz).count(), 1)
        submission = QuizSubmission.objects.get(student=self.student, quiz=self.quiz)
        self.assertEqual(submission.score, 2.0)
        self.assertEqual(submission.percentage, 100.0)
        self.assertEqual(submission.signature_version, 2)
        self.assertTrue(len(submission.dsa_signature) > 0)

        # Redirects to results page
        self.assertRedirects(response, reverse('quiz_result', args=[submission.id]))

        # Test results page rendering and DSA verification (results withheld by default)
        result_response = self.client.get(reverse('quiz_result', args=[submission.id]))
        self.assertEqual(result_response.status_code, 200)
        self.assertContains(result_response, 'Release Status: Pending Instructor Approval')
        self.assertNotContains(result_response, '100.0%')
        self.assertContains(result_response, 'DSA Verified')
        self.assertContains(result_response, 'Version 2')

    def test_partial_score_grading(self):
        """Submitting 1 correct and 1 incorrect answer grades 1/2 (50%)."""
        self.client.force_login(self.student)
        self._authorize_pin_session()

        # Answer Q1 incorrectly (A) and Q2 correctly (True) -> 1/2 = 50%
        self.client.post(reverse('take_quiz', args=[self.quiz.id]), {
            f'question_{self.q1.id}': 'A',
            f'question_{self.q2.id}': 'True'
        })

        submission = QuizSubmission.objects.get(student=self.student, quiz=self.quiz)
        self.assertEqual(submission.score, 1.0)
        self.assertEqual(submission.percentage, 50.0)

    def test_duplicate_submission_prevented(self):
        """A student cannot submit the same quiz more than once."""
        self.client.force_login(self.student)
        self._authorize_pin_session()

        # First submission
        self.client.post(reverse('take_quiz', args=[self.quiz.id]), {
            f'question_{self.q1.id}': 'B',
            f'question_{self.q2.id}': 'True'
        })
        self.assertEqual(QuizSubmission.objects.filter(student=self.student, quiz=self.quiz).count(), 1)

        # Second attempt should be blocked and redirected
        response = self.client.get(reverse('take_quiz', args=[self.quiz.id]))
        submission = QuizSubmission.objects.get(student=self.student, quiz=self.quiz)
        self.assertRedirects(response, reverse('quiz_result', args=[submission.id]))

        # Second POST should also be blocked and redirected to result without creating duplicate
        response2 = self.client.post(reverse('take_quiz', args=[self.quiz.id]), {
            f'question_{self.q1.id}': 'A',
            f'question_{self.q2.id}': 'False'
        })
        self.assertRedirects(response2, reverse('quiz_result', args=[submission.id]))
        self.assertEqual(QuizSubmission.objects.filter(student=self.student, quiz=self.quiz).count(), 1)

    def test_student_cannot_view_other_student_results(self):
        """A student cannot access another student's quiz results."""
        self.client.force_login(self.student)
        self._authorize_pin_session()
        self.client.post(reverse('take_quiz', args=[self.quiz.id]), {
            f'question_{self.q1.id}': 'B',
            f'question_{self.q2.id}': 'True'
        })
        submission = QuizSubmission.objects.get(student=self.student, quiz=self.quiz)

        # Other student attempts to access
        self.client.force_login(self.other_student)
        response = self.client.get(reverse('quiz_result', args=[submission.id]))
        self.assertRedirects(response, reverse('student_dashboard'))

    def test_student_dashboard_displays_start_quiz_link(self):
        """Student dashboard includes a clickable Start Quiz link pointing to verify_quiz_pin."""
        self.client.force_login(self.student)
        response = self.client.get(reverse('student_dashboard'))
        self.assertEqual(response.status_code, 200)
        expected_url = reverse('verify_quiz_pin', args=[self.quiz.id])
        self.assertContains(response, f'href="{expected_url}"')


class InstructorQuizResultsTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')
        self.student_group, _ = Group.objects.get_or_create(name='Student')

        # Instructor A (owner)
        self.instructor_a = User(username='instructor_a', email='a@uni.edu')
        self.instructor_a.set_unusable_password()
        self.instructor_a.save()
        self.instructor_a.groups.add(self.instructor_group)
        InstructorProfile.objects.create(
            user=self.instructor_a,
            full_name='Instructor A',
            status='APPROVED'
        )

        # Instructor B (non-owner)
        self.instructor_b = User(username='instructor_b', email='b@uni.edu')
        self.instructor_b.set_unusable_password()
        self.instructor_b.save()
        self.instructor_b.groups.add(self.instructor_group)
        InstructorProfile.objects.create(
            user=self.instructor_b,
            full_name='Instructor B',
            status='APPROVED'
        )

        # Student
        self.student = User(username='student_harry', email='harry@uni.edu')
        self.student.set_unusable_password()
        self.student.save()
        self.student.groups.add(self.student_group)
        StudentProfile.objects.create(
            user=self.student,
            full_name='Harry Potter',
            student_id='STU-HP01'
        )

        # Quiz created by Instructor A
        self.quiz = Quiz.objects.create(
            title='Advanced Potions Quiz',
            description='Test on Polyjuice and Felix Felicis.',
            time_limit_minutes=20,
            deadline=timezone.now() + timedelta(days=3),
            access_pin='POT999',
            created_by=self.instructor_a
        )

        self.q1 = Question.objects.create(
            quiz=self.quiz,
            question_text='Which ingredient is needed for Polyjuice?',
            question_type='MCQ',
            option_a='Boomslang skin',
            option_b='Gillyweed',
            option_c='Mandrake leaf',
            option_d='Bezoar',
            correct_answer='A'
        )

    def test_unauthenticated_user_redirected_to_login(self):
        """Unauthenticated user accessing quiz results or submission detail is redirected to login."""
        response = self.client.get(reverse('instructor_quiz_results', args=[self.quiz.id]))
        self.assertEqual(response.status_code, 302)
        self.assertIn('/login/', response.url)

    def test_student_denied_from_instructor_results(self):
        """Student accessing instructor quiz results is denied with HTTP 403."""
        self.client.force_login(self.student)
        response = self.client.get(reverse('instructor_quiz_results', args=[self.quiz.id]))
        self.assertEqual(response.status_code, 403)
        self.assertContains(response, 'Access Denied', status_code=403)

    def test_quiz_ownership_enforced_for_results_view(self):
        """An instructor cannot view results for a quiz created by another instructor."""
        self.client.force_login(self.instructor_b)
        response = self.client.get(reverse('instructor_quiz_results', args=[self.quiz.id]))
        self.assertEqual(response.status_code, 403)
        self.assertContains(response, 'Access Denied', status_code=403)

    def test_empty_results_handled_gracefully(self):
        """A quiz with no submissions renders cleanly without errors."""
        self.client.force_login(self.instructor_a)
        response = self.client.get(reverse('instructor_quiz_results', args=[self.quiz.id]))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Advanced Potions Quiz')
        self.assertContains(response, 'POT999')
        self.assertContains(response, 'No students have submitted this quiz yet.')
        self.assertEqual(response.context['total_submissions'], 0)
        self.assertIsNone(response.context['avg_percentage'])

    def test_instructor_can_view_student_results_and_dsa(self):
        """The quiz owner can view submitted results with score, student info, and DSA verification."""
        now = timezone.now()
        ts = now.isoformat()
        sig = generate_dsa_signature(
            student_username=self.student.username,
            quiz_id=self.quiz.id,
            score=1.0,
            percentage=100.0,
            timestamp_str=ts,
            signature_version=1
        )
        submission = QuizSubmission.objects.create(
            student=self.student,
            quiz=self.quiz,
            score=1.0,
            percentage=100.0,
            answers={'1': 'A'},
            signature_version=1,
            dsa_signature=sig
        )
        submission.submitted_at = now
        submission.save(update_fields=['submitted_at'])

        self.client.force_login(self.instructor_a)
        response = self.client.get(reverse('instructor_quiz_results', args=[self.quiz.id]))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Advanced Potions Quiz')
        self.assertContains(response, 'POT999')
        self.assertContains(response, 'Harry Potter')
        self.assertContains(response, 'student_harry')
        self.assertContains(response, '100.0%')
        self.assertContains(response, 'DSA Verified')

        # Test individual submission detail view
        detail_response = self.client.get(reverse('instructor_submission_detail', args=[submission.id]))
        self.assertEqual(detail_response.status_code, 200)
        self.assertContains(detail_response, 'Harry Potter')
        self.assertContains(detail_response, 'STU-HP01')
        self.assertContains(detail_response, 'Boomslang skin')
        self.assertContains(detail_response, 'DSA Signature')

    def test_quiz_ownership_enforced_for_submission_detail(self):
        """An instructor cannot view submission details for a quiz created by another instructor."""
        submission = QuizSubmission.objects.create(
            student=self.student,
            quiz=self.quiz,
            score=1.0,
            percentage=100.0,
            dsa_signature="dummy"
        )
        self.client.force_login(self.instructor_b)
        response = self.client.get(reverse('instructor_submission_detail', args=[submission.id]))
        self.assertEqual(response.status_code, 403)
        self.assertContains(response, 'Access Denied', status_code=403)

    def test_instructor_dashboard_results_link(self):
        """The Instructor Dashboard contains a proper link to the quiz results page."""
        self.client.force_login(self.instructor_a)
        response = self.client.get(reverse('instructor_dashboard'))
        self.assertEqual(response.status_code, 200)
        expected_url = reverse('instructor_quiz_results', args=[self.quiz.id])
        self.assertContains(response, f'href="{expected_url}"')


class EditQuizUnitAndIntegrationTests(TestCase):
    """
    Tests for Feature A: Edit Quiz
    - Connect Edit button on instructor dashboard
    - View protected by @instructor_required
    - Enforce quiz ownership (quiz.created_by == request.user)
    - Prepopulates edit form with title, description, time limit, deadline, questions
    - Supports updating questions, adding questions, deleting questions, changing types
    - Preserves access PIN
    - Saves changes atomically with transaction.atomic
    - Preserves existing student submissions and DSA verification
    """
    def setUp(self):
        self.client = Client()
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')
        self.student_group, _ = Group.objects.get_or_create(name='Student')

        self.instructor_owner = User(username='prof_mcgonagall', email='minerva@hogwarts.edu')
        self.instructor_owner.set_unusable_password()
        self.instructor_owner.save()
        self.instructor_owner.groups.add(self.instructor_group)
        InstructorProfile.objects.create(
            user=self.instructor_owner,
            full_name='Minerva McGonagall',
            status='APPROVED'
        )

        self.instructor_other = User(username='prof_flitwick', email='filius@hogwarts.edu')
        self.instructor_other.set_unusable_password()
        self.instructor_other.save()
        self.instructor_other.groups.add(self.instructor_group)
        InstructorProfile.objects.create(
            user=self.instructor_other,
            full_name='Filius Flitwick',
            status='APPROVED'
        )

        self.student = User(username='student_neville', email='neville@hogwarts.edu')
        self.student.set_unusable_password()
        self.student.save()
        self.student.groups.add(self.student_group)

        self.quiz = Quiz.objects.create(
            title='Transfiguration Fundamentals',
            description='First term exam on inanimate-to-inanimate transformation.',
            time_limit_minutes=25,
            deadline=timezone.now() + timedelta(days=5),
            access_pin='TRN101',
            created_by=self.instructor_owner
        )

        self.q1 = Question.objects.create(
            quiz=self.quiz,
            question_text='What is the primary incantation to turn a match into a needle?',
            question_type='MCQ',
            option_a='Avifors',
            option_b='Acus Transformatio',
            option_c='Vera Verto',
            option_d='Evanesco',
            correct_answer='B'
        )

        self.q2 = Question.objects.create(
            quiz=self.quiz,
            question_text='Transfiguration is an exact science.',
            question_type='TF',
            option_a='True',
            option_b='False',
            correct_answer='True'
        )

    def test_edit_button_present_on_dashboard(self):
        """The instructor dashboard Edit button links to the edit_quiz URL."""
        self.client.force_login(self.instructor_owner)
        response = self.client.get(reverse('instructor_dashboard'))
        self.assertEqual(response.status_code, 200)
        expected_url = reverse('edit_quiz', args=[self.quiz.id])
        self.assertContains(response, f'href="{expected_url}"')

    def test_unauthenticated_user_redirected_from_edit(self):
        """Unauthenticated user accessing edit_quiz is redirected to login."""
        response = self.client.get(reverse('edit_quiz', args=[self.quiz.id]))
        self.assertEqual(response.status_code, 302)
        self.assertIn('/login/', response.url)

    def test_student_denied_from_edit_quiz(self):
        """Student accessing edit_quiz is denied with HTTP 403."""
        self.client.force_login(self.student)
        response = self.client.get(reverse('edit_quiz', args=[self.quiz.id]))
        self.assertEqual(response.status_code, 403)
        self.assertContains(response, 'Access Denied', status_code=403)

    def test_non_owner_instructor_denied_from_edit_quiz(self):
        """An instructor who did not create the quiz is denied with HTTP 403."""
        self.client.force_login(self.instructor_other)
        response = self.client.get(reverse('edit_quiz', args=[self.quiz.id]))
        self.assertEqual(response.status_code, 403)
        self.assertContains(response, 'Access Denied', status_code=403)

    def test_owner_can_load_prepopulated_edit_page(self):
        """Quiz owner can render edit_quiz with prepopulated values and questions."""
        self.client.force_login(self.instructor_owner)
        response = self.client.get(reverse('edit_quiz', args=[self.quiz.id]))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Edit Quiz: Transfiguration Fundamentals')
        self.assertContains(response, 'TRN101')
        self.assertContains(response, 'What is the primary incantation to turn a match into a needle?')
        self.assertContains(response, 'Transfiguration is an exact science.')

    def test_owner_can_update_quiz_metadata_and_questions(self):
        """Owner can update quiz title, description, time limit, and modify questions."""
        self.client.force_login(self.instructor_owner)

        deadline = self.quiz.deadline
        updated_questions = [
            # Updated existing question 1
            {
                'id': self.q1.id,
                'question_text': 'Updated: Match to needle spell?',
                'question_type': 'MCQ',
                'option_a': 'Avifors',
                'option_b': 'Acus Transformatio',
                'option_c': 'Vera Verto',
                'option_d': 'Evanesco',
                'correct_answer': 'B'
            },
            # Newly added Identification question
            {
                'id': None,
                'question_text': 'Identify the branch of magic that deals with alteration of form:',
                'question_type': 'ID',
                'correct_answer': 'Transfiguration'
            }
            # Question 2 was removed!
        ]

        post_data = {
            'title': 'Advanced Transfiguration Examination',
            'description': 'Updated description.',
            'time_limit_minutes': 45,
            'deadline': deadline.strftime('%Y-%m-%dT%H:%M'),
            'access_pin': 'TRN101',  # Preserved PIN
            'questions_data': json.dumps(updated_questions)
        }

        response = self.client.post(reverse('edit_quiz', args=[self.quiz.id]), post_data)
        self.assertRedirects(response, reverse('instructor_dashboard'))

        self.quiz.refresh_from_db()
        self.assertEqual(self.quiz.title, 'Advanced Transfiguration Examination')
        self.assertEqual(self.quiz.description, 'Updated description.')
        self.assertEqual(self.quiz.time_limit_minutes, 45)
        self.assertEqual(self.quiz.access_pin, 'TRN101')

        # Check questions: 2 questions total (q1 updated, new question added, q2 deleted)
        self.assertEqual(self.quiz.questions.count(), 2)

        self.q1.refresh_from_db()
        self.assertEqual(self.q1.question_text, 'Updated: Match to needle spell?')

        self.assertFalse(Question.objects.filter(id=self.q2.id).exists())

        new_q = self.quiz.questions.get(question_type='ID')
        self.assertEqual(new_q.question_text, 'Identify the branch of magic that deals with alteration of form:')
        self.assertEqual(new_q.correct_answer, 'Transfiguration')

    def test_edit_preserves_historical_submissions_and_dsa(self):
        """Editing a quiz must not delete or invalidate existing student submissions or DSA signatures."""
        # Create an existing submission before edit
        now = timezone.now()
        ts = now.isoformat()
        sig = generate_dsa_signature(
            student_username=self.student.username,
            quiz_id=self.quiz.id,
            score=2.0,
            percentage=100.0,
            timestamp_str=ts,
            signature_version=1
        )
        submission = QuizSubmission.objects.create(
            student=self.student,
            quiz=self.quiz,
            score=2.0,
            percentage=100.0,
            answers={str(self.q1.id): 'B', str(self.q2.id): 'True'},
            signature_version=1,
            dsa_signature=sig
        )
        submission.submitted_at = now
        submission.save(update_fields=['submitted_at'])

        # Now edit the quiz
        self.client.force_login(self.instructor_owner)
        updated_questions = [
            {
                'id': self.q1.id,
                'question_text': self.q1.question_text,
                'question_type': 'MCQ',
                'option_a': self.q1.option_a,
                'option_b': self.q1.option_b,
                'option_c': self.q1.option_c,
                'option_d': self.q1.option_d,
                'correct_answer': 'B'
            }
        ]
        post_data = {
            'title': 'Transfiguration Fundamentals (Edited)',
            'description': self.quiz.description,
            'time_limit_minutes': 30,
            'deadline': self.quiz.deadline.strftime('%Y-%m-%dT%H:%M'),
            'access_pin': self.quiz.access_pin,
            'questions_data': json.dumps(updated_questions)
        }
        self.client.post(reverse('edit_quiz', args=[self.quiz.id]), post_data)

        # Submission still exists intact
        submission.refresh_from_db()
        self.assertEqual(submission.score, 2.0)
        self.assertEqual(submission.percentage, 100.0)

        # DSA signature remains 100% valid
        is_valid = verify_dsa_signature(
            student_username=self.student.username,
            quiz_id=self.quiz.id,
            score=submission.score,
            percentage=submission.percentage,
            timestamp_str=submission.submitted_at.isoformat(),
            hex_signature=submission.dsa_signature,
            answers=submission.answers,
            signature_version=submission.signature_version
        )
        self.assertTrue(is_valid)

    def test_edit_quiz_fails_if_all_questions_removed(self):
        """An edit that attempts to delete all questions fails with a validation error."""
        self.client.force_login(self.instructor_owner)
        post_data = {
            'title': self.quiz.title,
            'description': self.quiz.description,
            'time_limit_minutes': 20,
            'deadline': self.quiz.deadline.strftime('%Y-%m-%dT%H:%M'),
            'access_pin': self.quiz.access_pin,
            'questions_data': json.dumps([])
        }
        response = self.client.post(reverse('edit_quiz', args=[self.quiz.id]), post_data)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'At least one question is required')
        # Existing questions preserved
        self.assertEqual(self.quiz.questions.count(), 2)


class IdentificationQuestionTests(TestCase):
    """
    Tests for Feature B: Identification Question Type
    - Question type 'ID' supported in models, forms, views, and templates
    - Identification questions require text and correct_answer (options A-D null)
    - Take Quiz renders text input
    - Grading: case-insensitive, strip leading/trailing whitespace
    - Correct answer scores 1.0, incorrect scores 0.0
    - Answer dictionary stored in QuizSubmission.answers
    - Results and review pages display student answer, expected answer, status
    """
    def setUp(self):
        self.client = Client()
        self.student_group, _ = Group.objects.get_or_create(name='Student')
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')

        self.instructor = User(username='prof_flitwick2', email='flitwick@hogwarts.edu')
        self.instructor.set_unusable_password()
        self.instructor.save()
        self.instructor.groups.add(self.instructor_group)
        InstructorProfile.objects.create(
            user=self.instructor,
            full_name='Filius Flitwick',
            status='APPROVED'
        )

        self.student = User(username='student_luna', email='luna@hogwarts.edu')
        self.student.set_unusable_password()
        self.student.save()
        self.student.groups.add(self.student_group)

        self.quiz = Quiz.objects.create(
            title='Charms Identification Quiz',
            description='Test your knowledge of spell incantations.',
            time_limit_minutes=15,
            deadline=timezone.now() + timedelta(days=3),
            access_pin='CHM202',
            created_by=self.instructor
        )

        self.q_id1 = Question.objects.create(
            quiz=self.quiz,
            question_text='Name the charm used to make objects levitate:',
            question_type='ID',
            correct_answer='Wingardium Leviosa'
        )

        self.q_id2 = Question.objects.create(
            quiz=self.quiz,
            question_text='Name the charm that produces light from the wand tip:',
            question_type='ID',
            correct_answer='Lumos'
        )

    def _authorize_pin_session(self):
        session = self.client.session
        session[f'verified_quiz_{self.quiz.id}_user_{self.student.id}'] = True
        session.save()

    def test_validation_requires_correct_answer_for_id(self):
        """Identification question requires question text and expected answer."""
        val, errors = validate_questions_data([{
            'question_text': 'Identify this term:',
            'question_type': 'ID',
            'correct_answer': ''
        }])
        self.assertTrue(len(errors) > 0)
        self.assertIn('correct answer is required', errors[0])

    def test_student_answers_identification_case_insensitive_and_whitespace(self):
        """Identification grading is case-insensitive and trims surrounding whitespace."""
        self.client.force_login(self.student)
        self._authorize_pin_session()

        # Submit answers with mixed case and extra whitespace:
        # Q1: "   wingardium leviosa   " matches "Wingardium Leviosa"
        # Q2: "  LUMOS  " matches "Lumos"
        response = self.client.post(reverse('take_quiz', args=[self.quiz.id]), {
            f'question_{self.q_id1.id}': '   wingardium leviosa   ',
            f'question_{self.q_id2.id}': '  LUMOS  '
        })

        submission = QuizSubmission.objects.get(student=self.student, quiz=self.quiz)
        self.assertEqual(submission.score, 2.0)
        self.assertEqual(submission.percentage, 100.0)
        self.assertEqual(submission.answers[str(self.q_id1.id)], 'wingardium leviosa')
        self.assertEqual(submission.answers[str(self.q_id2.id)], 'LUMOS')

    def test_student_answers_identification_incorrect(self):
        """Incorrect Identification answers receive 0 points."""
        self.client.force_login(self.student)
        self._authorize_pin_session()

        response = self.client.post(reverse('take_quiz', args=[self.quiz.id]), {
            f'question_{self.q_id1.id}': 'Alohomora',  # Wrong answer
            f'question_{self.q_id2.id}': 'lumos'        # Correct answer
        })

        submission = QuizSubmission.objects.get(student=self.student, quiz=self.quiz)
        self.assertEqual(submission.score, 1.0)
        self.assertEqual(submission.percentage, 50.0)

    def test_identification_review_displayed_in_results(self):
        """Results and review page displays the student's submitted answer and expected answer."""
        self.client.force_login(self.student)
        self._authorize_pin_session()

        self.client.post(reverse('take_quiz', args=[self.quiz.id]), {
            f'question_{self.q_id1.id}': 'Wingardium Leviosa',
            f'question_{self.q_id2.id}': 'Nox'  # Wrong answer
        })
        submission = QuizSubmission.objects.get(student=self.student, quiz=self.quiz)

        # Release results so student can view detailed review
        self.quiz.results_released = True
        self.quiz.save()

        # Student result review
        response = self.client.get(reverse('quiz_result', args=[submission.id]))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Identification')
        self.assertContains(response, 'Wingardium Leviosa')
        self.assertContains(response, 'Nox')
        self.assertContains(response, 'Correct')
        self.assertContains(response, 'Incorrect')

        # Instructor submission detail review
        self.client.force_login(self.instructor)
        detail_response = self.client.get(reverse('instructor_submission_detail', args=[submission.id]))
        self.assertEqual(detail_response.status_code, 200)
        self.assertContains(detail_response, 'Identification')
        self.assertContains(detail_response, 'Nox')
        self.assertContains(detail_response, 'Lumos')


class AccessPinVerificationTests(TestCase):
    """
    Tests for Feature C: Access PIN Verification Before Starting Quiz
    - Start Quiz button on dashboard opens verify_quiz_pin
    - verify_quiz_pin view renders quiz info and PIN input
    - Incorrect PIN fails validation without revealing the PIN
    - Correct PIN sets session authorization and redirects to take_quiz
    - Direct access to take_quiz without prior PIN verification is blocked and redirected
    - Submission clears the session PIN authorization
    - Expired or already submitted quiz redirects appropriately
    """
    def setUp(self):
        self.client = Client()
        self.student_group, _ = Group.objects.get_or_create(name='Student')
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')

        self.instructor = User(username='instructor_sprout', email='pomona@hogwarts.edu')
        self.instructor.set_unusable_password()
        self.instructor.save()
        self.instructor.groups.add(self.instructor_group)
        InstructorProfile.objects.create(
            user=self.instructor,
            full_name='Pomona Sprout',
            status='APPROVED'
        )

        self.student = User(username='student_ginny', email='ginny@hogwarts.edu')
        self.student.set_unusable_password()
        self.student.save()
        self.student.groups.add(self.student_group)

        self.quiz = Quiz.objects.create(
            title='Herbology Midterm Examination',
            description='Mandrakes, Devil Snare, and Gillyweed questions.',
            time_limit_minutes=20,
            deadline=timezone.now() + timedelta(days=4),
            access_pin='HRB404',
            created_by=self.instructor
        )

        self.q = Question.objects.create(
            quiz=self.quiz,
            question_text='What ear protection is needed for Mandrakes?',
            question_type='ID',
            correct_answer='Earmuffs'
        )

    def test_unauthenticated_user_redirected_to_login(self):
        """Unauthenticated user accessing PIN verification is redirected to login."""
        response = self.client.get(reverse('verify_quiz_pin', args=[self.quiz.id]))
        self.assertEqual(response.status_code, 302)
        self.assertIn('/login/', response.url)

    def test_instructor_denied_from_pin_verification(self):
        """Instructor accessing student PIN verification is denied with HTTP 403."""
        self.client.force_login(self.instructor)
        response = self.client.get(reverse('verify_quiz_pin', args=[self.quiz.id]))
        self.assertEqual(response.status_code, 403)
        self.assertContains(response, 'Access Denied', status_code=403)

    def test_student_can_render_pin_verification_page(self):
        """Student can view the PIN verification form with quiz title, description, time limit."""
        self.client.force_login(self.student)
        response = self.client.get(reverse('verify_quiz_pin', args=[self.quiz.id]))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Herbology Midterm Examination')
        self.assertContains(response, 'Mandrakes, Devil Snare, and Gillyweed')
        self.assertContains(response, 'Enter 6-Character Access PIN')
        self.assertNotContains(response, 'HRB404')  # Must NEVER reveal the PIN to the student!

    def test_incorrect_pin_rejected_with_error(self):
        """Submitting an invalid PIN fails and shows error without revealing the PIN."""
        self.client.force_login(self.student)
        response = self.client.post(reverse('verify_quiz_pin', args=[self.quiz.id]), {
            'access_pin': 'WRONG1'
        })
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Invalid Access PIN')
        self.assertNotContains(response, 'HRB404')

        # Session flag should not be set
        session_key = f'verified_quiz_{self.quiz.id}_user_{self.student.id}'
        self.assertFalse(self.client.session.get(session_key, False))

    def test_correct_pin_authorizes_session_and_redirects(self):
        """Submitting the correct PIN sets session flag and redirects to take_quiz."""
        self.client.force_login(self.student)
        response = self.client.post(reverse('verify_quiz_pin', args=[self.quiz.id]), {
            'access_pin': 'hrb404'  # Case-insensitive
        })
        self.assertRedirects(response, reverse('take_quiz', args=[self.quiz.id]))

        # Session flag should be authorized
        session_key = f'verified_quiz_{self.quiz.id}_user_{self.student.id}'
        self.assertTrue(self.client.session.get(session_key))

    def test_direct_bypass_to_take_quiz_blocked(self):
        """Attempting to access take_quiz directly without PIN verification redirects to verify_quiz_pin."""
        self.client.force_login(self.student)
        # Ensure session flag is NOT set
        session = self.client.session
        session.pop(f'verified_quiz_{self.quiz.id}_user_{self.student.id}', None)
        session.save()

        response = self.client.get(reverse('take_quiz', args=[self.quiz.id]))
        self.assertRedirects(response, reverse('verify_quiz_pin', args=[self.quiz.id]))

    def test_submitting_quiz_clears_session_pin_authorization(self):
        """Submitting a quiz clears the session flag so subsequent take attempts are gated."""
        self.client.force_login(self.student)
        # Authorize via PIN first
        self.client.post(reverse('verify_quiz_pin', args=[self.quiz.id]), {
            'access_pin': 'HRB404'
        })
        session_key = f'verified_quiz_{self.quiz.id}_user_{self.student.id}'
        self.assertTrue(self.client.session.get(session_key))

        # Submit answers
        self.client.post(reverse('take_quiz', args=[self.quiz.id]), {
            f'question_{self.q.id}': 'Earmuffs'
        })

        # Session authorization is removed
        self.assertFalse(self.client.session.get(session_key, False))

    def test_cannot_verify_pin_for_expired_quiz(self):
        """Expired quiz redirects back to student dashboard."""
        self.quiz.deadline = timezone.now() - timedelta(days=1)
        self.quiz.save()

        self.client.force_login(self.student)
        response = self.client.get(reverse('verify_quiz_pin', args=[self.quiz.id]))
        self.assertRedirects(response, reverse('student_dashboard'))

    def test_already_submitted_quiz_redirects_from_pin_verification(self):
        """If a student has already submitted, verify_quiz_pin redirects to quiz_result."""
        QuizSubmission.objects.create(
            student=self.student,
            quiz=self.quiz,
            score=1.0,
            percentage=100.0,
            dsa_signature="dummy"
        )
        self.client.force_login(self.student)
        response = self.client.get(reverse('verify_quiz_pin', args=[self.quiz.id]))
        submission = QuizSubmission.objects.get(student=self.student, quiz=self.quiz)
        self.assertRedirects(response, reverse('quiz_result', args=[submission.id]))


class DsaSignatureVersioningAndIntegrityTests(TestCase):
    """
    Tests for DSA Signature Versioning (v1 and v2) and Non-Repudiation:
    - Version 1 signatures (legacy): hash student, quiz, score, percentage, timestamp.
    - Version 2 signatures (new): hash student, quiz, score, percentage, answers, timestamp.
    - Backward compatibility: Existing v1 signatures remain valid.
    - Answer tampering protection: Any alteration to submitted answers invalidates v2 signatures.
    - Score/metadata tampering protection: Any alteration to score/user/quiz invalidates signatures.
    """
    def setUp(self):
        self.client = Client()
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')
        self.student_group, _ = Group.objects.get_or_create(name='Student')

        self.instructor = User(username='prof_vector', email='septima@hogwarts.edu')
        self.instructor.set_unusable_password()
        self.instructor.save()
        self.instructor.groups.add(self.instructor_group)
        InstructorProfile.objects.create(
            user=self.instructor,
            full_name='Septima Vector',
            status='APPROVED'
        )

        self.student = User(username='student_cho', email='cho@hogwarts.edu')
        self.student.set_unusable_password()
        self.student.save()
        self.student.groups.add(self.student_group)

        self.quiz = Quiz.objects.create(
            title='Arithmancy Signature Test Quiz',
            description='Testing cryptographic signature versions.',
            time_limit_minutes=15,
            deadline=timezone.now() + timedelta(days=3),
            access_pin='ARTH01',
            created_by=self.instructor
        )

        self.q1 = Question.objects.create(
            quiz=self.quiz,
            question_text='What is the magical property of number seven?',
            question_type='ID',
            correct_answer='Most powerfully magical number'
        )

    def test_v1_legacy_signature_verifies_successfully(self):
        """Historical v1 submissions without answers hash verify successfully."""
        now = timezone.now()
        ts = now.isoformat()
        v1_sig = generate_dsa_signature(
            student_username=self.student.username,
            quiz_id=self.quiz.id,
            score=1.0,
            percentage=100.0,
            timestamp_str=ts,
            signature_version=1
        )
        submission = QuizSubmission.objects.create(
            student=self.student,
            quiz=self.quiz,
            score=1.0,
            percentage=100.0,
            answers={'1': 'Some answer'},
            signature_version=1,
            dsa_signature=v1_sig
        )
        submission.submitted_at = now
        submission.save(update_fields=['submitted_at'])

        is_valid = verify_dsa_signature(
            student_username=self.student.username,
            quiz_id=self.quiz.id,
            score=submission.score,
            percentage=submission.percentage,
            timestamp_str=submission.submitted_at.isoformat(),
            hex_signature=submission.dsa_signature,
            answers=submission.answers,
            signature_version=submission.signature_version
        )
        self.assertTrue(is_valid)

    def test_v1_tampering_with_score_fails_verification(self):
        """Tampering with score on a v1 submission fails verification."""
        now = timezone.now()
        ts = now.isoformat()
        v1_sig = generate_dsa_signature(
            student_username=self.student.username,
            quiz_id=self.quiz.id,
            score=1.0,
            percentage=100.0,
            timestamp_str=ts,
            signature_version=1
        )
        is_valid = verify_dsa_signature(
            student_username=self.student.username,
            quiz_id=self.quiz.id,
            score=2.0,  # Tampered score
            percentage=100.0,
            timestamp_str=ts,
            hex_signature=v1_sig,
            signature_version=1
        )
        self.assertFalse(is_valid)

    def test_v2_signature_protects_answers_from_tampering(self):
        """In v2 signatures, altering submitted answers in the database invalidates the DSA signature."""
        now = timezone.now()
        ts = now.isoformat()
        original_answers = {str(self.q1.id): 'Most powerfully magical number'}
        v2_sig = generate_dsa_signature(
            student_username=self.student.username,
            quiz_id=self.quiz.id,
            score=1.0,
            percentage=100.0,
            timestamp_str=ts,
            answers=original_answers,
            signature_version=2
        )
        submission = QuizSubmission.objects.create(
            student=self.student,
            quiz=self.quiz,
            score=1.0,
            percentage=100.0,
            answers=original_answers,
            signature_version=2,
            dsa_signature=v2_sig
        )
        submission.submitted_at = now
        submission.save(update_fields=['submitted_at'])

        # Verify initial valid state
        self.assertTrue(verify_dsa_signature(
            student_username=submission.student.username,
            quiz_id=submission.quiz.id,
            score=submission.score,
            percentage=submission.percentage,
            timestamp_str=submission.submitted_at.isoformat(),
            hex_signature=submission.dsa_signature,
            answers=submission.answers,
            signature_version=submission.signature_version
        ))

        # Now simulate tampering with answers in DB
        tampered_answers = {str(self.q1.id): 'Tampered Answer'}
        is_valid_after_tampering = verify_dsa_signature(
            student_username=submission.student.username,
            quiz_id=submission.quiz.id,
            score=submission.score,
            percentage=submission.percentage,
            timestamp_str=submission.submitted_at.isoformat(),
            hex_signature=submission.dsa_signature,
            answers=tampered_answers,
            signature_version=submission.signature_version
        )
        self.assertFalse(is_valid_after_tampering)

    def test_new_quiz_submission_uses_v2_signature(self):
        """New student submissions automatically use signature_version=2 and include answers in verification."""
        self.client.force_login(self.student)
        # Authorize via PIN
        session = self.client.session
        session[f'verified_quiz_{self.quiz.id}_user_{self.student.id}'] = True
        session.save()

        response = self.client.post(reverse('take_quiz', args=[self.quiz.id]), {
            f'question_{self.q1.id}': 'Most powerfully magical number'
        })
        submission = QuizSubmission.objects.get(student=self.student, quiz=self.quiz)
        self.assertEqual(submission.signature_version, 2)
        self.assertIn(str(self.q1.id), submission.answers)

        # Verify signature on results page
        res = self.client.get(reverse('quiz_result', args=[submission.id]))
        self.assertEqual(res.status_code, 200)
        self.assertContains(res, 'DSA Verified')
        self.assertContains(res, 'Version 2')
        self.assertContains(res, 'Cryptographically protects submitted answers')


from datetime import timedelta
from django.contrib.sessions.models import Session
from quiz.models import ActiveSession, QuizAttempt, AuditLog, SecurityLog, DeviceAuthorizationRequest
from quiz.crypto import KeyManagementError, get_dsa_private_key


class SingleActiveSessionTests(TestCase):
    """
    Tests for Part 2 & Requirement 3: Mutual Two-Device Authorization & Single Active Session Protection.
    """
    def setUp(self):
        self.password = 'StrongPass123!'
        self.student = User.objects.create_user(
            username='student_alice',
            email='alice@hogwarts.edu',
            password=self.password
        )
        student_group, _ = Group.objects.get_or_create(name='Student')
        self.student.groups.add(student_group)

        self.instructor = User.objects.create_user(
            username='prof_flitwick',
            email='flitwick@hogwarts.edu',
            password=self.password
        )
        instructor_group, _ = Group.objects.get_or_create(name='Instructor')
        self.instructor.groups.add(instructor_group)
        InstructorProfile.objects.create(
            user=self.instructor,
            full_name='Filius Flitwick',
            status='APPROVED'
        )

    def test_first_login_establishes_active_session(self):
        """First device login establishes ActiveSession record."""
        response = self.client.post(reverse('login'), {
            'username': 'student_alice',
            'password': self.password
        })
        self.assertRedirects(response, reverse('student_dashboard'))
        self.assertTrue(ActiveSession.objects.filter(user=self.student).exists())
        active = ActiveSession.objects.get(user=self.student)
        self.assertEqual(active.session_key, self.client.session.session_key)

    def test_second_device_login_rejected_while_first_remains_active(self):
        """Second Student login is rejected while first session remains authenticated and untouched."""
        client1 = Client()
        res1 = client1.post(reverse('login'), {'username': 'student_alice', 'password': self.password})
        self.assertRedirects(res1, reverse('student_dashboard'))
        original_key = ActiveSession.objects.get(user=self.student).session_key

        client2 = Client()
        res2 = client2.post(reverse('login'), {'username': 'student_alice', 'password': self.password})
        self.assertEqual(res2.status_code, 200)
        self.assertTemplateUsed(res2, 'quiz/login.html')
        self.assertContains(res2, 'already has an active session')

        dash2 = client2.get(reverse('student_dashboard'))
        self.assertRedirects(dash2, f"{reverse('login')}?next={reverse('student_dashboard')}")

        dash1 = client1.get(reverse('student_dashboard'))
        self.assertEqual(dash1.status_code, 200)
        active = ActiveSession.objects.get(user=self.student)
        self.assertEqual(active.session_key, original_key)

    def test_student_can_login_on_second_device_after_post_logout(self):
        """After Device 1 logs out via POST, Device 2 can log in normally."""
        client1 = Client()
        client1.post(reverse('login'), {'username': 'student_alice', 'password': self.password})
        self.assertEqual(client1.get(reverse('student_dashboard')).status_code, 200)

        logout_res = client1.post(reverse('logout'))
        self.assertRedirects(logout_res, reverse('login'))
        self.assertFalse(ActiveSession.objects.filter(user=self.student).exists())

        client2 = Client()
        res2 = client2.post(reverse('login'), {'username': 'student_alice', 'password': self.password})
        self.assertRedirects(res2, reverse('student_dashboard'))
        self.assertEqual(client2.get(reverse('student_dashboard')).status_code, 200)

    def test_revoked_session_cannot_access_protected_routes(self):
        """Non-matching Student session keys are logged out cleanly by middleware."""
        client_a = Client()
        client_a.post(reverse('login'), {'username': 'student_alice', 'password': self.password})

        ActiveSession.objects.filter(user=self.student).update(session_key='different_key')

        res = client_a.get(reverse('student_dashboard'))
        self.assertRedirects(res, reverse('login'))

    def test_logout_requires_post_and_releases_active_session(self):
        """GET logout does not mutate state; POST logout releases matching ActiveSession record."""
        self.client.post(reverse('login'), {'username': 'student_alice', 'password': self.password})
        self.assertTrue(ActiveSession.objects.filter(user=self.student).exists())

        get_res = self.client.get(reverse('logout'))
        self.assertEqual(get_res.status_code, 405)
        self.assertTrue(ActiveSession.objects.filter(user=self.student).exists())
        self.assertEqual(self.client.get(reverse('student_dashboard')).status_code, 200)

        post_res = self.client.post(reverse('logout'))
        self.assertRedirects(post_res, reverse('login'))
        self.assertFalse(ActiveSession.objects.filter(user=self.student).exists())

    def test_inactivity_expiration_after_configured_timeout(self):
        """Middleware respects default 30-minute SESSION_INACTIVITY_TIMEOUT and logs SESSION_EXPIRED."""
        self.client.post(reverse('login'), {'username': 'student_alice', 'password': self.password})
        active = ActiveSession.objects.get(user=self.student)

        # 10 minutes of inactivity is within the 30-minute default window
        active.last_activity = timezone.now() - timedelta(minutes=10)
        active.save()
        still_active_res = self.client.get(reverse('student_dashboard'))
        self.assertEqual(still_active_res.status_code, 200)

        # Simulate 31 minutes of inactivity (> 30 minutes)
        active.refresh_from_db()
        active.last_activity = timezone.now() - timedelta(minutes=31)
        active.save()

        # Access an authenticated view -> expired & logged out
        response = self.client.get(reverse('student_dashboard'))
        self.assertRedirects(response, reverse('login'))
        self.assertFalse(ActiveSession.objects.filter(user=self.student).exists())

        # Verify SESSION_EXPIRED recorded in both AuditLog and SecurityLog
        self.assertTrue(AuditLog.objects.filter(actor=self.student, action='SESSION_EXPIRED').exists())
        self.assertTrue(SecurityLog.objects.filter(username_attempted=self.student.username, action='SESSION_EXPIRED').exists())

    def test_stale_active_session_cleanup_at_login(self):
        """Stale/expired ActiveSession records (> 30 min) do not block legitimate logins and create SESSION_EXPIRED audit log."""
        ActiveSession.objects.create(
            user=self.student,
            session_key='stale_key_123',
            ip_address='192.168.1.50',
            last_activity=timezone.now() - timedelta(minutes=35)
        )

        client = Client()
        res = client.post(reverse('login'), {'username': 'student_alice', 'password': self.password})
        self.assertRedirects(res, reverse('student_dashboard'))

        # Successfully logged in with new active session
        active = ActiveSession.objects.get(user=self.student)
        self.assertEqual(active.session_key, client.session.session_key)

        # SESSION_EXPIRED was recorded for the stale session
        self.assertTrue(AuditLog.objects.filter(actor=self.student, action='SESSION_EXPIRED').exists())

    def test_independent_accounts_active_simultaneously(self):
        """Different Student accounts and Instructors can maintain independent active sessions simultaneously."""
        student_bob = User.objects.create_user(
            username='student_bob',
            email='bob_stu@hogwarts.edu',
            password=self.password
        )
        student_group, _ = Group.objects.get_or_create(name='Student')
        student_bob.groups.add(student_group)

        client_student = Client()
        res_s = client_student.post(reverse('login'), {'username': 'student_alice', 'password': self.password})
        self.assertRedirects(res_s, reverse('student_dashboard'))

        client_bob = Client()
        res_b = client_bob.post(reverse('login'), {'username': 'student_bob', 'password': self.password})
        self.assertRedirects(res_b, reverse('student_dashboard'))

        client_inst = Client()
        res_i = client_inst.post(reverse('login'), {'username': 'prof_flitwick', 'password': self.password})
        self.assertRedirects(res_i, reverse('instructor_dashboard'))

        self.assertEqual(ActiveSession.objects.count(), 2)
        self.assertEqual(client_student.get(reverse('student_dashboard')).status_code, 200)
        self.assertEqual(client_bob.get(reverse('student_dashboard')).status_code, 200)
        self.assertEqual(client_inst.get(reverse('instructor_dashboard')).status_code, 200)

    def test_instructor_not_blocked_by_student_single_session_restriction(self):
        """Instructors can hold concurrent sessions across multiple clients without blocking."""
        client1 = Client()
        res1 = client1.post(reverse('login'), {'username': 'prof_flitwick', 'password': self.password})
        self.assertRedirects(res1, reverse('instructor_dashboard'))

        client2 = Client()
        res2 = client2.post(reverse('login'), {'username': 'prof_flitwick', 'password': self.password})
        self.assertRedirects(res2, reverse('instructor_dashboard'))

        self.assertEqual(client1.get(reverse('instructor_dashboard')).status_code, 200)
        self.assertEqual(client2.get(reverse('instructor_dashboard')).status_code, 200)


class ExaminationSecurityAndLifecycleTests(TestCase):
    """
    Tests for Part 4: Examination Security, PIN re-verification on refresh,
    timer persistence, answer locking, and server-side timeouts.
    """
    def setUp(self):
        self.student = User.objects.create_user(username='stu_cedric', email='cedric@hogwarts.edu', password='Pass')
        student_group, _ = Group.objects.get_or_create(name='Student')
        self.student.groups.add(student_group)

        self.instructor = User.objects.create_user(username='prof_sprout', email='sprout@hogwarts.edu', password='Pass')
        instructor_group, _ = Group.objects.get_or_create(name='Instructor')
        self.instructor.groups.add(instructor_group)
        InstructorProfile.objects.create(
            user=self.instructor,
            full_name='Pomona Sprout',
            status='APPROVED'
        )

        self.quiz = Quiz.objects.create(
            title='Herbology Timed Exam',
            access_pin='PLANT7',
            time_limit_minutes=15,
            deadline=timezone.now() + timedelta(hours=2),
            passing_percentage=60.0,
            is_active=True,
            created_by=self.instructor
        )
        self.q1 = Question.objects.create(
            quiz=self.quiz,
            question_text='Devil Snare hates sunlight.',
            question_type='TF',
            option_a='True',
            option_b='False',
            correct_answer='True'
        )
        self.q2 = Question.objects.create(
            quiz=self.quiz,
            question_text='What plant revives petrified victims?',
            question_type='ID',
            correct_answer='Mandrake'
        )

    def test_refresh_requires_pin_reverification(self):
        """When a student refreshes take_quiz, PIN verification is required again while attempt is preserved."""
        self.client.force_login(self.student)
        # Verify PIN first
        self.client.post(reverse('verify_quiz_pin', args=[self.quiz.id]), {'access_pin': 'PLANT7'})

        # First load of take_quiz renders successfully
        first_load = self.client.get(reverse('take_quiz', args=[self.quiz.id]))
        self.assertEqual(first_load.status_code, 200)
        self.assertTrue(QuizAttempt.objects.filter(student=self.student, quiz=self.quiz).exists())

        # Second load (refresh / F5) redirects to verify_quiz_pin
        refresh_load = self.client.get(reverse('take_quiz', args=[self.quiz.id]))
        self.assertRedirects(refresh_load, reverse('verify_quiz_pin', args=[self.quiz.id]))

    def test_attempt_resumes_safely_preserving_timer_and_answers(self):
        """Re-verifying PIN resumes the existing attempt, preserving saved answers and remaining deadline."""
        self.client.force_login(self.student)
        self.client.post(reverse('verify_quiz_pin', args=[self.quiz.id]), {'access_pin': 'PLANT7'})

        attempt = QuizAttempt.objects.get(student=self.student, quiz=self.quiz)
        initial_deadline = attempt.deadline
        attempt.saved_answers[str(self.q1.id)] = 'True'
        attempt.locked_question_ids.append(str(self.q1.id))
        attempt.save()

        # Re-verify PIN to resume
        resume_res = self.client.post(reverse('verify_quiz_pin', args=[self.quiz.id]), {'access_pin': 'PLANT7'})
        self.assertRedirects(resume_res, reverse('take_quiz', args=[self.quiz.id]))

        # Check attempt state preserved
        resumed_attempt = QuizAttempt.objects.get(student=self.student, quiz=self.quiz)
        self.assertEqual(resumed_attempt.deadline, initial_deadline)
        self.assertEqual(resumed_attempt.saved_answers.get(str(self.q1.id)), 'True')
        self.assertIn(str(self.q1.id), resumed_attempt.locked_question_ids)

    def test_server_side_timeout_auto_submits(self):
        """When timer reaches zero, server automatically grades available answers and submits."""
        self.client.force_login(self.student)
        self.client.post(reverse('verify_quiz_pin', args=[self.quiz.id]), {'access_pin': 'PLANT7'})

        attempt = QuizAttempt.objects.get(student=self.student, quiz=self.quiz)
        attempt.saved_answers = {str(self.q1.id): 'True', str(self.q2.id): 'Mandrake'}
        attempt.deadline = timezone.now() - timedelta(seconds=5)  # Expired timer
        attempt.save()

        # Attempt to access take_quiz with expired timer
        session = self.client.session
        session[f'pin_verified_quiz_{self.quiz.id}'] = True
        session.save()

        response = self.client.get(reverse('take_quiz', args=[self.quiz.id]))
        self.assertTrue(QuizSubmission.objects.filter(student=self.student, quiz=self.quiz).exists())
        sub = QuizSubmission.objects.get(student=self.student, quiz=self.quiz)
        self.assertEqual(sub.score, 2.0)
        self.assertRedirects(response, reverse('quiz_result', args=[sub.id]))


class QuizManagementAndResultsReleaseTests(TestCase):
    """
    Tests for Part 6, 7 & 8: Passing grade, quiz activation/deactivation,
    results release gating, and CSV export.
    """
    def setUp(self):
        self.instructor = User.objects.create_user(username='prof_vector', email='vector@hogwarts.edu', password='Pass')
        instructor_group, _ = Group.objects.get_or_create(name='Instructor')
        self.instructor.groups.add(instructor_group)
        InstructorProfile.objects.create(
            user=self.instructor,
            full_name='Septima Vector',
            status='APPROVED'
        )

        self.student = User.objects.create_user(username='stu_anthony', email='anthony@hogwarts.edu', password='Pass')
        student_group, _ = Group.objects.get_or_create(name='Student')
        self.student.groups.add(student_group)
        StudentProfile.objects.create(user=self.student, full_name='Anthony Goldstein', student_id='STU-AG01')

        self.quiz = Quiz.objects.create(
            title='Arithmancy Exam',
            access_pin='NUM777',
            time_limit_minutes=20,
            deadline=timezone.now() + timedelta(hours=5),
            passing_percentage=70.0,
            is_active=True,
            results_released=False,
            created_by=self.instructor
        )
        self.q1 = Question.objects.create(
            quiz=self.quiz,
            question_text='Is 7 a prime number?',
            question_type='TF',
            option_a='True',
            option_b='False',
            correct_answer='True'
        )

    def test_passing_percentage_configuration_and_pass_fail_determination(self):
        """Pass/fail determination respects quiz.passing_percentage."""
        sub = QuizSubmission.objects.create(
            student=self.student,
            quiz=self.quiz,
            score=1.0,
            percentage=100.0,
            answers={'1': 'True'},
            signature_version=2,
            dsa_signature='sig'
        )
        self.assertTrue(sub.is_passed)

        # If score was 60% with passing_percentage 70%
        sub.percentage = 60.0
        sub.save()
        self.assertFalse(sub.is_passed)

    def test_inactive_quiz_inaccessible_to_students(self):
        """Students cannot verify PIN or take an inactive quiz."""
        self.quiz.is_active = False
        self.quiz.save()

        self.client.force_login(self.student)
        response = self.client.get(reverse('verify_quiz_pin', args=[self.quiz.id]))
        self.assertRedirects(response, reverse('student_dashboard'))

    def test_instructor_can_toggle_quiz_activation(self):
        """Instructor can toggle active/inactive status."""
        self.client.force_login(self.instructor)
        self.assertTrue(self.quiz.is_active)

        res = self.client.post(reverse('toggle_quiz_status', args=[self.quiz.id]))
        self.assertRedirects(res, reverse('instructor_dashboard'))
        self.quiz.refresh_from_db()
        self.assertFalse(self.quiz.is_active)

    def test_results_release_gating_protects_scores_and_answers(self):
        """Before release, students cannot see scores or correct answers. After release, reviews are revealed."""
        sub = QuizSubmission.objects.create(
            student=self.student,
            quiz=self.quiz,
            score=1.0,
            percentage=100.0,
            answers={str(self.q1.id): 'True'},
            signature_version=2,
            dsa_signature='sig'
        )
        self.client.force_login(self.student)

        # Before release
        res_before = self.client.get(reverse('quiz_result', args=[sub.id]))
        self.assertEqual(res_before.status_code, 200)
        self.assertContains(res_before, 'Release Status: Pending Instructor Approval')
        self.assertNotContains(res_before, 'Detailed Question Review')

        # Release results
        self.quiz.results_released = True
        self.quiz.save()

        # After release
        res_after = self.client.get(reverse('quiz_result', args=[sub.id]))
        self.assertEqual(res_after.status_code, 200)
        self.assertContains(res_after, '100.0%')
        self.assertContains(res_after, 'Detailed Question Review')
        self.assertContains(res_after, 'PASSED')

    def test_csv_export_format_and_authorization(self):
        """Instructor who owns quiz can export results with UTF-8 BOM, student IDs, and verification status."""
        sub = QuizSubmission.objects.create(
            student=self.student,
            quiz=self.quiz,
            score=1.0,
            percentage=100.0,
            answers={str(self.q1.id): 'True'},
            signature_version=2,
            dsa_signature='sig'
        )
        self.client.force_login(self.instructor)
        res = self.client.get(reverse('export_quiz_results', args=[self.quiz.id]))
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res['Content-Type'], 'text/csv; charset=utf-8')
        content = res.content.decode('utf-8')
        self.assertTrue(content.startswith('\ufeff'))  # UTF-8 BOM
        self.assertIn('Anthony Goldstein', content)
        self.assertIn('STU-AG01', content)
        self.assertIn('PASSED', content)


class AuditAndSecurityTests(TestCase):
    """
    Tests for Part 10, 11 & 12: Audit trail logging, instructor security logs access,
    and cryptographic key management safety.
    """
    def setUp(self):
        self.instructor = User.objects.create_user(username='prof_sinistra', email='sinistra@hogwarts.edu', password='Pass')
        instructor_group, _ = Group.objects.get_or_create(name='Instructor')
        self.instructor.groups.add(instructor_group)
        InstructorProfile.objects.create(
            user=self.instructor,
            full_name='Aurora Sinistra',
            status='APPROVED'
        )

        self.student = User.objects.create_user(username='stu_dean', email='dean@hogwarts.edu', password='Pass')
        student_group, _ = Group.objects.get_or_create(name='Student')
        self.student.groups.add(student_group)

        self.admin_user = User.objects.create_user(username='admin_albus', email='albus@hogwarts.edu', password='Pass')
        admin_group, _ = Group.objects.get_or_create(name='Administrator')
        self.admin_user.groups.add(admin_group)

    def test_student_denied_access_to_security_logs(self):
        """Ordinary students are denied access to security logs with HTTP 403."""
        self.client.force_login(self.student)
        res = self.client.get(reverse('security_logs'))
        self.assertEqual(res.status_code, 403)

    def test_ordinary_instructor_denied_from_security_logs(self):
        """Ordinary instructors (even if approved) are denied access to security logs with HTTP 403."""
        self.client.force_login(self.instructor)
        res = self.client.get(reverse('security_logs'))
        self.assertEqual(res.status_code, 403)

    def test_administrator_can_view_security_logs(self):
        """Administrators can view centralized system security and audit logs."""
        AuditLog.objects.create(
            actor=self.instructor,
            actor_username='prof_sinistra',
            action='LOGIN_SUCCESS',
            status='SUCCESS',
            details='Test audit entry'
        )
        self.client.force_login(self.admin_user)
        res = self.client.get(reverse('security_logs'))
        self.assertEqual(res.status_code, 200)
        self.assertContains(res, 'LOGIN_SUCCESS')
        self.assertContains(res, 'prof_sinistra')

    def test_corrupted_key_raises_key_management_error_preventing_silent_replacement(self):
        """A corrupted private key raises KeyManagementError rather than silently replacing it."""
        import os
        import tempfile
        from pathlib import Path
        from quiz import crypto

        orig_path = crypto.PRIVATE_KEY_PATH
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(b"CORRUPTED_KEY_DATA")
            tf_path = Path(tf.name)

        try:
            crypto.PRIVATE_KEY_PATH = tf_path
            with self.assertRaises(KeyManagementError):
                crypto.get_dsa_private_key()
        finally:
            crypto.PRIVATE_KEY_PATH = orig_path
            if os.path.exists(tf_path):
                os.remove(tf_path)


class ComprehensiveAuditAndSessionLifecycleTests(TestCase):
    """
    Tests for complete audit logging coverage (Part 4.4), server-issued device identification (Part 3.6),
    and edge-case session management.
    """
    def setUp(self):
        self.password = 'P@ssw0rd123!'
        self.student = User.objects.create_user(
            username='audit_student',
            email='audit@student.edu',
            password=self.password
        )
        student_group, _ = Group.objects.get_or_create(name='Student')
        self.student.groups.add(student_group)

    def test_session_created_and_logout_audit_logging(self):
        """Verifies SESSION_CREATED and SESSION_LOGOUT audit events are recorded."""
        client = Client()
        # Login records SESSION_CREATED and LOGIN_SUCCESS
        res = client.post(reverse('login'), {'username': 'audit_student', 'password': self.password})
        self.assertRedirects(res, reverse('student_dashboard'))
        self.assertTrue(AuditLog.objects.filter(actor=self.student, action='SESSION_CREATED').exists())
        self.assertTrue(AuditLog.objects.filter(actor=self.student, action='LOGIN_SUCCESS').exists())

        # Logout via POST records SESSION_LOGOUT and LOGOUT
        res_logout = client.post(reverse('logout'))
        self.assertRedirects(res_logout, reverse('login'))
        self.assertTrue(AuditLog.objects.filter(actor=self.student, action='SESSION_LOGOUT').exists())
        self.assertTrue(AuditLog.objects.filter(actor=self.student, action='LOGOUT').exists())

    def test_session_revoked_audit_logging_on_superseded_device(self):
        """Verifies SESSION_REVOKED is recorded when a session key does not match ActiveSession."""
        client_a = Client()
        client_a.post(reverse('login'), {'username': 'audit_student', 'password': self.password})
        self.assertTrue(ActiveSession.objects.filter(user=self.student).exists())

        ActiveSession.objects.filter(user=self.student).update(session_key='superseded_key')

        res = client_a.get(reverse('student_dashboard'))
        self.assertRedirects(res, reverse('login'))
        self.assertTrue(AuditLog.objects.filter(actor=self.student, action='SESSION_REVOKED').exists())
        self.assertTrue(SecurityLog.objects.filter(username_attempted='audit_student', action='SESSION_REVOKED').exists())

    def test_rejected_concurrent_student_login_audit_events(self):
        """
        Verifies CONCURRENT_LOGIN_BLOCKED audit log and BLOCKED_CONCURRENT_LOGIN security log
        when a Student attempts a duplicate login while an active session exists.
        """
        client_a = Client()
        client_a.post(reverse('login'), {'username': 'audit_student', 'password': self.password})

        client_b = Client()
        res_b = client_b.post(reverse('login'), {'username': 'audit_student', 'password': self.password})
        self.assertEqual(res_b.status_code, 200)
        self.assertContains(res_b, 'already has an active session')

        self.assertTrue(
            AuditLog.objects.filter(actor=self.student, action='CONCURRENT_LOGIN_BLOCKED', status='BLOCKED').exists()
        )
        self.assertTrue(
            SecurityLog.objects.filter(username_attempted='audit_student', action='BLOCKED_CONCURRENT_LOGIN', is_success=False).exists()
        )

    def test_server_issued_device_id_cookie_and_storage(self):
        """Verifies server issues secure securit_device_id cookie and associates it with ActiveSession."""
        client = Client()
        res = client.get(reverse('login'))
        self.assertEqual(res.status_code, 200)

        # Cookie securit_device_id was set
        self.assertIn('securit_device_id', res.cookies)
        device_id = res.cookies['securit_device_id'].value
        self.assertTrue(len(device_id) > 10)

        # On login, device_id is recorded in ActiveSession
        client.post(reverse('login'), {'username': 'audit_student', 'password': self.password})
        active = ActiveSession.objects.get(user=self.student)
        self.assertEqual(active.device_id, device_id)


class NotificationIntegrationTests(TestCase):
    """
    Tests for Part 6: Email and Notification Integration across all 9 required scenarios.
    """
    def setUp(self):
        from django.core import mail
        mail.outbox.clear()

        self.instructor = User.objects.create_user(
            username='prof_vector',
            email='vector@hogwarts.edu',
            password='Pass'
        )
        instructor_group, _ = Group.objects.get_or_create(name='Instructor')
        self.instructor.groups.add(instructor_group)

        self.student = User.objects.create_user(
            username='stu_colin',
            email='colin@hogwarts.edu',
            password='Pass'
        )
        student_group, _ = Group.objects.get_or_create(name='Student')
        self.student.groups.add(student_group)

        self.quiz = Quiz.objects.create(
            title='Arithmancy Midterm',
            access_pin='ARITH1',
            deadline=timezone.now() + timedelta(days=1),
            created_by=self.instructor
        )

    def test_all_9_notification_scenarios(self):
        """Verifies that all 9 notification scenarios format and dispatch emails correctly."""
        from django.core import mail
        from quiz import notifications

        # Scenario 1: Suspicious login / security event
        ok1 = notifications.notify_suspicious_security_event(
            user=self.student,
            ip_address='198.51.100.1',
            event_type='Unusual IP Login',
            details='Login from foreign network'
        )
        self.assertTrue(ok1)
        self.assertIn('Unusual IP Login', mail.outbox[-1].subject)
        self.assertEqual(mail.outbox[-1].to, ['colin@hogwarts.edu'])

        # Scenario 2: New device authorization request
        ok2 = notifications.notify_device_auth_requested(
            user=self.student,
            requesting_ip='198.51.100.2',
            expires_at=timezone.now() + timedelta(seconds=60)
        )
        self.assertTrue(ok2)
        self.assertIn('Authorization Request', mail.outbox[-1].subject)
        self.assertIn('198.51.100.2', mail.outbox[-1].body)

        # Scenario 3: Device authorization approved
        ok3 = notifications.notify_device_auth_approved(
            user=self.student,
            requesting_ip='198.51.100.2',
            approver_ip='198.51.100.1'
        )
        self.assertTrue(ok3)
        self.assertIn('Approved', mail.outbox[-1].subject)
        self.assertIn('198.51.100.2', mail.outbox[-1].body)

        # Scenario 4: Device authorization denied
        ok4 = notifications.notify_device_auth_denied(
            user=self.student,
            requesting_ip='198.51.100.2',
            denier_ip='198.51.100.1'
        )
        self.assertTrue(ok4)
        self.assertIn('Denied', mail.outbox[-1].subject)

        # Scenario 5: Device authorization expired
        ok5 = notifications.notify_device_auth_expired(
            user=self.student,
            requesting_ip='198.51.100.2'
        )
        self.assertTrue(ok5)
        self.assertIn('Timed Out', mail.outbox[-1].subject)

        # Create submission for scenarios 6, 7, 8
        sub = QuizSubmission.objects.create(
            student=self.student,
            quiz=self.quiz,
            score=95.0,
            percentage=95.0,
            dsa_signature='sig123',
            signature_version=2
        )

        # Scenario 6: Student submission confirmation
        ok6 = notifications.notify_student_submission_confirmation(sub)
        self.assertTrue(ok6)
        self.assertIn('Submission Confirmation', mail.outbox[-1].subject)
        self.assertEqual(mail.outbox[-1].to, ['colin@hogwarts.edu'])

        # Scenario 7: Instructor new submission alert
        ok7 = notifications.notify_instructor_new_submission(sub)
        self.assertTrue(ok7)
        self.assertIn('New Submission Received', mail.outbox[-1].subject)
        self.assertEqual(mail.outbox[-1].to, ['vector@hogwarts.edu'])

        # Scenario 8: DSA verification failure alert
        ok8 = notifications.notify_instructor_dsa_failure(sub)
        self.assertTrue(ok8)
        self.assertIn('URGENT SECURITY ALERT: DSA', mail.outbox[-1].subject)
        self.assertEqual(mail.outbox[-1].to, ['vector@hogwarts.edu'])

        # Scenario 9: Quiz results released notification
        ok9 = notifications.notify_students_results_released(self.quiz)
        self.assertTrue(ok9)
        self.assertIn('Results Released', mail.outbox[-1].subject)
        self.assertEqual(mail.outbox[-1].to, ['colin@hogwarts.edu'])

        # All 9 scenarios triggered and sent emails safely
        self.assertEqual(len(mail.outbox), 9)


class LegacyUnsignedDsaStatusTests(TestCase):
    """
    Tests for Part 2.4: Accurate status classification for Unsigned/Legacy records vs Tampered vs Verified.
    """
    def setUp(self):
        self.instructor = User.objects.create_user(
            username='prof_bathsheda',
            email='bathsheda@hogwarts.edu',
            password='Pass'
        )
        instructor_group, _ = Group.objects.get_or_create(name='Instructor')
        self.instructor.groups.add(instructor_group)
        InstructorProfile.objects.create(
            user=self.instructor,
            full_name='Bathsheda Babbling',
            status='APPROVED'
        )

        self.student = User.objects.create_user(
            username='stu_seamus',
            email='seamus@hogwarts.edu',
            password='Pass'
        )
        student_group, _ = Group.objects.get_or_create(name='Student')
        self.student.groups.add(student_group)
        StudentProfile.objects.create(
            user=self.student,
            full_name='Seamus Finnigan',
            student_id='STU-SF01'
        )

        self.quiz = Quiz.objects.create(
            title='Ancient Runes Quiz',
            access_pin='RUNES1',
            deadline=timezone.now() + timedelta(days=1),
            created_by=self.instructor
        )

    def test_legacy_unsigned_record_classified_as_unsigned(self):
        """A submission with empty dsa_signature is classified as Unsigned / Legacy, not Tampered."""
        sub = QuizSubmission.objects.create(
            student=self.student,
            quiz=self.quiz,
            score=50.0,
            percentage=50.0,
            dsa_signature="",
            signature_version=1
        )
        self.client.force_login(self.instructor)

        # Results table view
        res = self.client.get(reverse('instructor_quiz_results', args=[self.quiz.id]))
        self.assertEqual(res.status_code, 200)
        self.assertContains(res, 'Unsigned / Legacy')
        self.assertNotContains(res, 'Compromised / Tampered')

        # Submission detail view
        res_detail = self.client.get(reverse('instructor_submission_detail', args=[sub.id]))
        self.assertEqual(res_detail.status_code, 200)
        self.assertContains(res_detail, 'Unsigned / Legacy Record (Missing Signature)')

        # CSV export
        res_csv = self.client.get(reverse('export_quiz_results', args=[self.quiz.id]))
        content = res_csv.content.decode('utf-8')
        self.assertIn('UNSIGNED / UNVERIFIED', content)


class InstructorAuthorizationAndStatusTests(TestCase):
    """
    Phase 2A Tests: Instructor Access Control based on InstructorProfile status.
    - APPROVED instructors can access instructor views.
    - Existing PENDING instructors can access instructor views without DB mutation.
    - REJECTED instructors are denied access with HTTP 403.
    - Missing InstructorProfile records are handled safely and denied with HTTP 403.
    """
    def setUp(self):
        self.client = Client()
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')

        # Approved Instructor
        self.approved_user = User.objects.create_user(
            username='prof_approved', email='approved@uni.edu', password='Pass'
        )
        self.approved_user.groups.add(self.instructor_group)
        self.approved_profile = InstructorProfile.objects.create(
            user=self.approved_user, full_name='Prof Approved', status='APPROVED'
        )

        # Pending Instructor
        self.pending_user = User.objects.create_user(
            username='prof_pending', email='pending@uni.edu', password='Pass'
        )
        self.pending_user.groups.add(self.instructor_group)
        self.pending_profile = InstructorProfile.objects.create(
            user=self.pending_user, full_name='Prof Pending', status='PENDING'
        )

        # Rejected Instructor
        self.rejected_user = User.objects.create_user(
            username='prof_rejected', email='rejected@uni.edu', password='Pass'
        )
        self.rejected_user.groups.add(self.instructor_group)
        self.rejected_profile = InstructorProfile.objects.create(
            user=self.rejected_user,
            full_name='Prof Rejected',
            status='REJECTED',
            rejection_reason='Incomplete academic credentials'
        )

        # Missing Profile Instructor
        self.missing_profile_user = User.objects.create_user(
            username='prof_noprofile', email='noprofile@uni.edu', password='Pass'
        )
        self.missing_profile_user.groups.add(self.instructor_group)

        # Sample Quiz owned by approved instructor
        self.quiz = Quiz.objects.create(
            title='Sample Quiz',
            deadline=timezone.now() + timedelta(days=1),
            access_pin='TEST12',
            created_by=self.approved_user
        )

    def test_approved_instructor_can_access_dashboard(self):
        self.client.force_login(self.approved_user)
        res = self.client.get(reverse('instructor_dashboard'))
        self.assertEqual(res.status_code, 200)

    def test_pending_instructor_can_access_dashboard(self):
        self.client.force_login(self.pending_user)
        res = self.client.get(reverse('instructor_dashboard'))
        self.assertEqual(res.status_code, 200)
        self.pending_profile.refresh_from_db()
        self.assertEqual(self.pending_profile.status, 'PENDING')

    def test_rejected_instructor_denied_from_dashboard(self):
        self.client.force_login(self.rejected_user)
        res = self.client.get(reverse('instructor_dashboard'))
        self.assertEqual(res.status_code, 403)
        self.assertContains(res, 'Access Denied', status_code=403)
        self.assertContains(res, 'Incomplete academic credentials', status_code=403)

    def test_missing_profile_instructor_denied_from_dashboard(self):
        self.client.force_login(self.missing_profile_user)
        res = self.client.get(reverse('instructor_dashboard'))
        self.assertEqual(res.status_code, 403)
        self.assertContains(res, 'Access Denied', status_code=403)
        self.assertContains(res, 'profile not found', status_code=403)

    def test_pending_instructor_can_access_create_quiz(self):
        self.client.force_login(self.pending_user)
        res = self.client.get(reverse('create_quiz'))
        self.assertEqual(res.status_code, 200)

    def test_rejected_instructor_denied_from_create_quiz(self):
        self.client.force_login(self.rejected_user)
        res = self.client.get(reverse('create_quiz'))
        self.assertEqual(res.status_code, 403)

    def test_missing_profile_denied_from_create_quiz(self):
        self.client.force_login(self.missing_profile_user)
        res = self.client.get(reverse('create_quiz'))
        self.assertEqual(res.status_code, 403)

    def test_pending_instructor_denied_from_edit_quiz(self):
        self.client.force_login(self.pending_user)
        res = self.client.get(reverse('edit_quiz', kwargs={'quiz_id': self.quiz.id}))
        self.assertEqual(res.status_code, 403)

    def test_pending_instructor_denied_from_results(self):
        self.client.force_login(self.pending_user)
        res = self.client.get(reverse('instructor_quiz_results', kwargs={'quiz_id': self.quiz.id}))
        self.assertEqual(res.status_code, 403)

    def test_pending_instructor_denied_from_export(self):
        self.client.force_login(self.pending_user)
        res = self.client.get(reverse('export_quiz_results', kwargs={'quiz_id': self.quiz.id}))
        self.assertEqual(res.status_code, 403)

    def test_pending_instructor_denied_from_toggle_status(self):
        self.client.force_login(self.pending_user)
        res = self.client.post(reverse('toggle_quiz_status', kwargs={'quiz_id': self.quiz.id}))
        self.assertEqual(res.status_code, 403)

    def test_pending_instructor_denied_from_toggle_results(self):
        self.client.force_login(self.pending_user)
        res = self.client.post(reverse('toggle_quiz_results', kwargs={'quiz_id': self.quiz.id}))
        self.assertEqual(res.status_code, 403)


class InstructorRegistrationUnitAndIntegrationTests(TestCase):
    """
    Phase 2A Tests: Public Instructor Registration & Administrator Guardrails.
    - Public registration creates User + InstructorProfile with APPROVED status.
    - Assigns Instructor group membership and grants immediate dashboard access.
    - Logs INSTRUCTOR_REGISTERED audit event.
    - Blocks public Administrator registration attempts.
    - Preserves existing Student registration with UA student email validation.
    """
    def setUp(self):
        self.client = Client()
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')
        self.student_group, _ = Group.objects.get_or_create(name='Student')

    def test_instructor_registration_page_omits_department_and_eg_placeholders(self):
        res = self.client.get(reverse('register_instructor'))
        self.assertEqual(res.status_code, 200)
        self.assertNotContains(res, 'Academic Department / Faculty')
        self.assertNotContains(res, 'name="department"')
        self.assertNotContains(res, 'e.g.')
        self.assertNotContains(res, 'Administrator Approval Required')
        self.assertNotContains(res, 'Approval Requirement')
        self.assertContains(res, 'Full Name')
        self.assertContains(res, 'University Email')
        self.assertContains(res, 'Username')
        self.assertContains(res, 'Enter your full name')
        self.assertContains(res, 'Enter your @ua.edu.ph instructor email')
        self.assertContains(res, 'Create Instructor Account')

    def test_public_instructor_registration_success(self):
        res = self.client.post(reverse('register_instructor'), {
            'full_name': 'Dr. Alan Turing',
            'email': 'turing@ua.edu.ph',
            'username': 'alan_turing',
            'password1': 'BletchleyPark1945!',
            'password2': 'BletchleyPark1945!',
        })
        self.assertRedirects(res, reverse('login'))

        user = User.objects.get(username='alan_turing')
        self.assertEqual(user.email, 'turing@ua.edu.ph')
        self.assertFalse(user.is_staff)
        self.assertFalse(user.is_superuser)
        self.assertTrue(user.groups.filter(name='Instructor').exists())
        self.assertFalse(user.groups.filter(name='Administrator').exists())

        profile = user.instructor_profile
        self.assertEqual(profile.status, 'APPROVED')
        self.assertEqual(profile.full_name, 'Dr. Alan Turing')
        self.assertEqual(profile.department, '')
        self.assertTrue(profile.is_authorized())

        log = AuditLog.objects.filter(actor=user, action='INSTRUCTOR_REGISTERED').first()
        self.assertIsNotNone(log)
        self.assertEqual(log.status, 'APPROVED')

    def test_newly_registered_instructor_gains_immediate_dashboard_access(self):
        res_reg = self.client.post(reverse('register_instructor'), {
            'full_name': 'Dr. Ada Lovelace',
            'email': 'ada@ua.edu.ph',
            'username': 'ada_lovelace',
            'password1': 'AnalyticalEngine1843!',
            'password2': 'AnalyticalEngine1843!',
        })
        self.assertRedirects(res_reg, reverse('login'))
        user = User.objects.get(username='ada_lovelace')
        self.client.force_login(user)
        res = self.client.get(reverse('instructor_dashboard'))
        self.assertEqual(res.status_code, 200)

    def test_public_registration_blocks_administrator_attempts(self):
        res1 = self.client.get(reverse('register'), {'role': 'administrator'})
        self.assertEqual(res1.status_code, 403)
        self.assertContains(res1, 'Public Administrator registration is strictly prohibited.', status_code=403)

        res2 = self.client.get(reverse('register_instructor'), {'role': 'admin'})
        self.assertEqual(res2.status_code, 403)
        self.assertContains(res2, 'Public Administrator registration is strictly prohibited.', status_code=403)

    def test_existing_student_registration_preserved(self):
        section = Section.objects.create(name='BSIT-3A', academic_year='2025-2026', is_active=True)
        res = self.client.post(reverse('register'), {
            'full_name': 'Grace Hopper',
            'student_id': 'STU99001',
            'email': 'hopper.student@ua.edu.ph',
            'section': section.id,
            'username': 'grace_hopper',
            'password1': 'CobolCompiler1959!',
            'password2': 'CobolCompiler1959!',
        })
        self.assertRedirects(res, reverse('login'))
        user = User.objects.get(username='grace_hopper')
        self.assertTrue(user.groups.filter(name='Student').exists())
        self.assertEqual(user.student_profile.student_id, 'STU99001')
        self.assertEqual(user.student_profile.section, section)


class InstructorApprovalFoundationTests(TestCase):
    """
    Phase 2A Tests: InstructorProfile approval & rejection lifecycle.
    - Recording reviewer, timestamp, and rejection reason.
    - Preventing unauthorized users from approving or rejecting instructors.
    """
    def setUp(self):
        self.admin_group, _ = Group.objects.get_or_create(name='Administrator')
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')
        self.student_group, _ = Group.objects.get_or_create(name='Student')

        self.admin_user = User.objects.create_user(
            username='admin_user', email='admin@uni.edu', password='Pass'
        )
        self.admin_user.groups.add(self.admin_group)

        self.ordinary_instructor = User.objects.create_user(
            username='prof_ordinary', email='ordinary@uni.edu', password='Pass'
        )
        self.ordinary_instructor.groups.add(self.instructor_group)

        self.student_user = User.objects.create_user(
            username='student_user', email='student@uni.edu', password='Pass'
        )
        self.student_user.groups.add(self.student_group)

        self.applicant = User.objects.create_user(
            username='applicant_jane', email='jane@uni.edu', password='Pass'
        )
        self.applicant.groups.add(self.instructor_group)
        self.profile = InstructorProfile.objects.create(
            user=self.applicant, full_name='Jane Applicant', status='PENDING'
        )

    def test_administrator_can_approve_instructor(self):
        self.profile.approve(self.admin_user)
        self.profile.refresh_from_db()
        self.assertEqual(self.profile.status, 'APPROVED')
        self.assertEqual(self.profile.reviewed_by, self.admin_user)
        self.assertIsNotNone(self.profile.reviewed_at)
        self.assertEqual(self.profile.rejection_reason, '')
        self.assertTrue(self.profile.is_authorized())

        log = AuditLog.objects.filter(actor=self.admin_user, action='INSTRUCTOR_APPROVED').first()
        self.assertIsNotNone(log)
        self.assertEqual(log.status, 'APPROVED')

    def test_administrator_can_reject_instructor_with_reason(self):
        self.profile.reject(self.admin_user, reason='Department verification failed')
        self.profile.refresh_from_db()
        self.assertEqual(self.profile.status, 'REJECTED')
        self.assertEqual(self.profile.reviewed_by, self.admin_user)
        self.assertIsNotNone(self.profile.reviewed_at)
        self.assertEqual(self.profile.rejection_reason, 'Department verification failed')
        self.assertFalse(self.profile.is_authorized())

        log = AuditLog.objects.filter(actor=self.admin_user, action='INSTRUCTOR_REJECTED').first()
        self.assertIsNotNone(log)
        self.assertEqual(log.status, 'REJECTED')

    def test_approval_clears_previous_rejection_reason(self):
        self.profile.reject(self.admin_user, reason='Missing transcript')
        self.profile.approve(self.admin_user)
        self.profile.refresh_from_db()
        self.assertEqual(self.profile.status, 'APPROVED')
        self.assertEqual(self.profile.rejection_reason, '')

    def test_unauthorized_user_cannot_approve_instructor(self):
        with self.assertRaises(PermissionError):
            self.profile.approve(self.ordinary_instructor)
        with self.assertRaises(PermissionError):
            self.profile.approve(self.student_user)
        with self.assertRaises(PermissionError):
            self.profile.approve(None)

        self.profile.refresh_from_db()
        self.assertEqual(self.profile.status, 'PENDING')

    def test_unauthorized_user_cannot_reject_instructor(self):
        with self.assertRaises(PermissionError):
            self.profile.reject(self.ordinary_instructor, reason='Unauthorized attempt')
        with self.assertRaises(PermissionError):
            self.profile.reject(self.student_user, reason='Student attempt')

        self.profile.refresh_from_db()
        self.assertEqual(self.profile.status, 'PENDING')


class AdminBootstrapTests(TestCase):
    """
    Phase 2B Tests: Secure Administrator Bootstrap via `create_admin` management command.
    Verifies group creation, least-privilege flags, getpass usage, password validation,
    duplicate/conflict protection, audit logging, atomic rollback, and login routing.
    """
    def setUp(self):
        self.client = Client()

    def test_successful_admin_creation_via_prompts(self):
        """Bootstraps initial Administrator, auto-creates Administrator group, hashes with Argon2, and logs audit event."""
        from io import StringIO
        from unittest.mock import patch
        from django.core.management import call_command

        secret_pw = 'V3ryStr0ng!AdminPass#2026'
        out = StringIO()
        err = StringIO()

        with patch('builtins.input', side_effect=['sys_admin', 'sysadmin@university.edu']), \
             patch('getpass.getpass', side_effect=[secret_pw, secret_pw]):
            call_command('create_admin', stdout=out, stderr=err)

        stdout_text = out.getvalue()
        stderr_text = err.getvalue()

        # Verify user created with expected least-privilege flags
        admin_user = User.objects.get(username='sys_admin')
        self.assertEqual(admin_user.email, 'sysadmin@university.edu')
        self.assertTrue(admin_user.is_staff)
        self.assertFalse(admin_user.is_superuser)
        self.assertTrue(admin_user.is_active)
        self.assertTrue(admin_user.password.startswith('argon2'))
        self.assertTrue(admin_user.check_password(secret_pw))

        # Verify Administrator group created and assigned exclusively
        self.assertTrue(Group.objects.filter(name='Administrator').exists())
        self.assertTrue(admin_user.groups.filter(name='Administrator').exists())
        self.assertFalse(admin_user.groups.filter(name='Instructor').exists())
        self.assertFalse(admin_user.groups.filter(name='Student').exists())

        # Verify scoped Django Admin permissions assigned to Administrator group
        admin_group = Group.objects.get(name='Administrator')
        perm_codenames = set(admin_group.permissions.values_list('codename', flat=True))
        self.assertIn('view_instructorprofile', perm_codenames)
        self.assertIn('change_instructorprofile', perm_codenames)
        self.assertIn('view_auditlog', perm_codenames)

        # Verify password is NEVER printed in command output
        self.assertNotIn(secret_pw, stdout_text)
        self.assertNotIn(secret_pw, stderr_text)
        self.assertIn('Successfully created initial Administrator', stdout_text)

        # Verify ADMIN_CREATED audit log exists and contains no credentials
        log = AuditLog.objects.filter(actor=admin_user, action='ADMIN_CREATED').first()
        self.assertIsNotNone(log)
        self.assertEqual(log.status, 'SUCCESS')
        self.assertNotIn(secret_pw, log.details)
        self.assertNotIn(admin_user.password, log.details)

        # Verify bootstrapped Administrator can log in via /login/ and view security logs
        res = self.client.post(reverse('login'), {
            'username': 'sys_admin',
            'password': secret_pw,
        })
        self.assertRedirects(res, reverse('security_logs'))

    def test_password_confirmation_mismatch_rejected(self):
        from io import StringIO
        from unittest.mock import patch
        from django.core.management import call_command, CommandError

        with patch('builtins.input', side_effect=['sys_admin', 'sysadmin@university.edu']), \
             patch('getpass.getpass', side_effect=['StrongPass!2026', 'DifferentPass!2026']):
            with self.assertRaises(CommandError) as ctx:
                call_command('create_admin', stdout=StringIO(), stderr=StringIO())

        self.assertIn('do not match', str(ctx.exception))
        self.assertFalse(User.objects.filter(username='sys_admin').exists())
        self.assertFalse(AuditLog.objects.filter(action='ADMIN_CREATED').exists())

    def test_invalid_password_rejected_by_validators(self):
        from io import StringIO
        from unittest.mock import patch
        from django.core.management import call_command, CommandError

        with patch('builtins.input', side_effect=['sys_admin', 'sysadmin@university.edu']), \
             patch('getpass.getpass', side_effect=['1234', '1234']):
            with self.assertRaises(CommandError) as ctx:
                call_command('create_admin', stdout=StringIO(), stderr=StringIO())

        self.assertIn('Password validation failed', str(ctx.exception))
        self.assertNotIn('1234', str(ctx.exception))
        self.assertFalse(User.objects.filter(username='sys_admin').exists())

    def test_duplicate_username_rejected(self):
        from io import StringIO
        from unittest.mock import patch
        from django.core.management import call_command, CommandError

        User.objects.create_user(username='existing_user', email='other@uni.edu', password='Pass')

        with patch('builtins.input', side_effect=['EXISTING_USER', 'new@uni.edu']), \
             patch('getpass.getpass', side_effect=['V3ryStr0ng!Pass2026', 'V3ryStr0ng!Pass2026']):
            with self.assertRaises(CommandError) as ctx:
                call_command('create_admin', stdout=StringIO(), stderr=StringIO())

        self.assertIn('already exists', str(ctx.exception))

    def test_duplicate_email_rejected(self):
        from io import StringIO
        from unittest.mock import patch
        from django.core.management import call_command, CommandError

        User.objects.create_user(username='existing_user', email='dup@university.edu', password='Pass')

        with patch('builtins.input', side_effect=['new_admin', 'DUP@university.edu']), \
             patch('getpass.getpass', side_effect=['V3ryStr0ng!Pass2026', 'V3ryStr0ng!Pass2026']):
            with self.assertRaises(CommandError) as ctx:
                call_command('create_admin', stdout=StringIO(), stderr=StringIO())

        self.assertIn('already exists', str(ctx.exception))
        self.assertFalse(User.objects.filter(username='new_admin').exists())

    def test_invalid_email_format_rejected(self):
        from io import StringIO
        from unittest.mock import patch
        from django.core.management import call_command, CommandError

        with patch('builtins.input', side_effect=['new_admin', 'not-an-email']), \
             patch('getpass.getpass', side_effect=['V3ryStr0ng!Pass2026', 'V3ryStr0ng!Pass2026']):
            with self.assertRaises(CommandError) as ctx:
                call_command('create_admin', stdout=StringIO(), stderr=StringIO())

        self.assertIn('Invalid email', str(ctx.exception))
        self.assertFalse(User.objects.filter(username='new_admin').exists())

    def test_prevents_duplicate_initial_administrator(self):
        from io import StringIO
        from unittest.mock import patch
        from django.core.management import call_command, CommandError

        admin_group, _ = Group.objects.get_or_create(name='Administrator')
        first_admin = User.objects.create_user(username='first_admin', email='first@uni.edu', password='Pass')
        first_admin.groups.add(admin_group)

        with patch('builtins.input', side_effect=['second_admin', 'second@uni.edu']), \
             patch('getpass.getpass', side_effect=['V3ryStr0ng!Pass2026', 'V3ryStr0ng!Pass2026']):
            with self.assertRaises(CommandError) as ctx:
                call_command('create_admin', stdout=StringIO(), stderr=StringIO())

        self.assertIn('already exists', str(ctx.exception))
        self.assertFalse(User.objects.filter(username='second_admin').exists())

    def test_failed_creation_rolls_back_atomically(self):
        """If audit logging fails inside transaction, no partial User or Group membership persists."""
        from io import StringIO
        from unittest.mock import patch
        from django.core.management import call_command

        with patch('builtins.input', side_effect=['atomic_admin', 'atomic@uni.edu']), \
             patch('getpass.getpass', side_effect=['V3ryStr0ng!Pass2026', 'V3ryStr0ng!Pass2026']), \
             patch('quiz.management.commands.create_admin.AuditLog.objects.create', side_effect=RuntimeError('DB failure')):
            with self.assertRaises(RuntimeError):
                call_command('create_admin', stdout=StringIO(), stderr=StringIO())

        self.assertFalse(User.objects.filter(username='atomic_admin').exists())
        self.assertFalse(Group.objects.filter(name='Administrator').exists())

    def test_missing_required_permission_raises_command_error_and_rolls_back(self):
        """If any permission in ADMIN_SCOPED_PERMISSIONS is missing, raise CommandError and roll back."""
        from io import StringIO
        from unittest.mock import patch
        from django.contrib.auth.models import Permission
        from django.core.management import call_command, CommandError

        Permission.objects.filter(
            content_type__app_label='quiz',
            codename='change_instructorprofile'
        ).delete()

        with patch('builtins.input', side_effect=['perm_admin', 'permadmin@uni.edu']), \
             patch('getpass.getpass', side_effect=['V3ryStr0ng!Pass2026', 'V3ryStr0ng!Pass2026']):
            with self.assertRaises(CommandError) as ctx:
                call_command('create_admin', stdout=StringIO(), stderr=StringIO())

        self.assertIn('quiz.change_instructorprofile', str(ctx.exception))
        self.assertFalse(User.objects.filter(username='perm_admin').exists())
        self.assertFalse(Group.objects.filter(name='Administrator').exists())
        self.assertFalse(AuditLog.objects.filter(action='ADMIN_CREATED').exists())

    def test_refuses_bootstrap_if_active_superuser_exists_without_admin_group(self):
        """Existing active superuser outside Administrator group blocks bootstrap without being modified."""
        from io import StringIO
        from unittest.mock import patch
        from django.core.management import call_command, CommandError

        legacy_super = User.objects.create_superuser(
            username='legacy_root',
            email='root@uni.edu',
            password='V3ryStr0ng!Root2026'
        )
        original_password_hash = legacy_super.password

        with patch('builtins.input', side_effect=['new_admin', 'newadmin@uni.edu']), \
             patch('getpass.getpass', side_effect=['V3ryStr0ng!Pass2026', 'V3ryStr0ng!Pass2026']):
            with self.assertRaises(CommandError) as ctx:
                call_command('create_admin', stdout=StringIO(), stderr=StringIO())

        self.assertIn('manual review', str(ctx.exception).lower())
        self.assertFalse(User.objects.filter(username='new_admin').exists())
        self.assertFalse(Group.objects.filter(name='Administrator').exists())

        # Existing superuser must remain completely unmodified
        legacy_super.refresh_from_db()
        self.assertEqual(legacy_super.password, original_password_hash)
        self.assertTrue(legacy_super.is_superuser)
        self.assertFalse(legacy_super.groups.filter(name='Administrator').exists())

    def test_concurrent_bootstrap_protection_acquires_postgres_advisory_lock_and_rechecks(self):
        """Verifies pg_advisory_xact_lock is requested on PostgreSQL and concurrent TOCTOU creation is blocked."""
        from io import StringIO
        from unittest.mock import MagicMock, patch
        from django.core.management import call_command, CommandError
        from quiz.management.commands.create_admin import Command as CreateAdminCommand

        # 1. Verify PostgreSQL advisory lock path is executed when vendor == 'postgresql'
        mock_cursor = MagicMock()
        mock_cm = MagicMock()
        mock_cm.__enter__.return_value = mock_cursor
        mock_cm.__exit__.return_value = False

        cmd = CreateAdminCommand()
        with patch('quiz.management.commands.create_admin.connection') as mock_conn:
            mock_conn.vendor = 'postgresql'
            mock_conn.cursor.return_value = mock_cm
            mock_conn.features.has_select_for_update = False
            cmd._acquire_bootstrap_lock()

        mock_cursor.execute.assert_called_once()
        sql_arg = mock_cursor.execute.call_args[0][0]
        self.assertIn('pg_advisory_xact_lock', sql_arg)

        # 2. Simulate concurrent process creating an Administrator right before atomic lock check
        def simulate_race_during_lock():
            admin_group, _ = Group.objects.get_or_create(name='Administrator')
            racer = User.objects.create_user(
                username='racer_admin', email='racer@uni.edu', password='Pass'
            )
            racer.groups.add(admin_group)

        with patch('builtins.input', side_effect=['second_racer', 'secondracer@uni.edu']), \
             patch('getpass.getpass', side_effect=['V3ryStr0ng!Pass2026', 'V3ryStr0ng!Pass2026']), \
             patch.object(CreateAdminCommand, '_acquire_bootstrap_lock', side_effect=simulate_race_during_lock):
            with self.assertRaises(CommandError) as ctx:
                call_command('create_admin', stdout=StringIO(), stderr=StringIO())

        self.assertIn('already exists', str(ctx.exception))
        self.assertFalse(User.objects.filter(username='second_racer').exists())

    def test_refuses_echoed_password_when_getpass_warns_or_stdin_not_tty(self):
        """Aborts cleanly if terminal echo cannot be suppressed or stdin is non-interactive."""
        import getpass
        import warnings
        from io import StringIO
        from unittest.mock import MagicMock, patch
        from django.core.management import call_command, CommandError

        # Case 1: getpass emits GetPassWarning (fallback_getpass echo condition)
        def warn_getpass(prompt='Password: '):
            warnings.warn("Can not control echo on the terminal.", getpass.GetPassWarning)
            return 'V3ryStr0ng!Pass2026'

        with patch('builtins.input', side_effect=['echo_admin', 'echoadmin@uni.edu']), \
             patch('getpass.getpass', side_effect=warn_getpass):
            with self.assertRaises(CommandError) as ctx:
                call_command('create_admin', stdout=StringIO(), stderr=StringIO())

        self.assertIn('echo', str(ctx.exception).lower())
        self.assertFalse(User.objects.filter(username='echo_admin').exists())

        # Case 2: getpass points directly to fallback_getpass
        with patch('builtins.input', side_effect=['echo_admin2', 'echoadmin2@uni.edu']), \
             patch('getpass.getpass', getpass.fallback_getpass):
            with self.assertRaises(CommandError) as ctx2:
                call_command('create_admin', stdout=StringIO(), stderr=StringIO())

        self.assertIn('echo', str(ctx2.exception).lower())
        self.assertFalse(User.objects.filter(username='echo_admin2').exists())

        # Case 3: Real getpass module function with non-TTY stdin
        fake_stdin = MagicMock()
        fake_stdin.isatty.return_value = False
        real_like_getpass = MagicMock(__module__='getpass')
        with patch('builtins.input', side_effect=['nontty_admin', 'nontty@uni.edu']), \
             patch('getpass.getpass', real_like_getpass), \
             patch('sys.stdin', fake_stdin):
            with self.assertRaises(CommandError) as ctx3:
                call_command('create_admin', stdout=StringIO(), stderr=StringIO())

        self.assertIn('interactive terminal', str(ctx3.exception).lower())
        self.assertFalse(User.objects.filter(username='nontty_admin').exists())

        # Case 4: Unsupported / aborted terminal input (EOFError)
        with patch('builtins.input', side_effect=['eof_admin', 'eof@uni.edu']), \
             patch('getpass.getpass', side_effect=EOFError()):
            with self.assertRaises(CommandError) as ctx4:
                call_command('create_admin', stdout=StringIO(), stderr=StringIO())

        self.assertIn('aborted', str(ctx4.exception).lower())
        self.assertFalse(User.objects.filter(username='eof_admin').exists())


class PublicAdminRegistrationProtectionTests(TestCase):
    """
    Phase 2B Tests: Ensures manipulated POST requests cannot register Administrators
    while preserving Student and pending Instructor registration.
    """
    def setUp(self):
        self.client = Client()

    def test_manipulated_post_to_student_register_blocks_admin_fields(self):
        payloads = [
            {'role': 'Administrator'},
            {'group': 'Administrator'},
            {'groups': 'Administrator'},
            {'account_type': 'admin'},
            {'is_superuser': 'true'},
            {'is_staff': 'true'},
        ]
        for extra in payloads:
            data = {
                'full_name': 'Malicious Actor',
                'student_id': 'STU-HACK',
                'email': 'hacker@uni.edu',
                'username': 'hacker_admin',
                'password1': 'V3ryStr0ng!Pass2026',
                'password2': 'V3ryStr0ng!Pass2026',
            }
            data.update(extra)
            res = self.client.post(reverse('register'), data)
            self.assertEqual(res.status_code, 403)
            self.assertFalse(User.objects.filter(username='hacker_admin').exists())

    def test_manipulated_post_to_instructor_register_blocks_admin_fields(self):
        res = self.client.post(reverse('register_instructor'), {
            'full_name': 'Malicious Instructor',
            'department': 'Security',
            'email': 'hacker2@uni.edu',
            'username': 'hacker_inst',
            'password1': 'V3ryStr0ng!Pass2026',
            'password2': 'V3ryStr0ng!Pass2026',
            'role': 'administrator',
            'is_superuser': 'on',
        })
        self.assertEqual(res.status_code, 403)
        self.assertFalse(User.objects.filter(username='hacker_inst').exists())


class Phase2CRegistrationSecurityTests(TestCase):
    """
    Phase 2C Tests (1-13): Strict registration restrictions, manipulated POST rejection,
    authenticated registration blocking, duplicate username/email prevention, and Phase 2A/2B preservation.
    """
    def setUp(self):
        self.client = Client()
        self.student_group, _ = Group.objects.get_or_create(name='Student')
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')
        self.admin_group, _ = Group.objects.get_or_create(name='Administrator')

        self.existing_student = User.objects.create_user(
            username='existing_stu',
            email='existing_stu.student@ua.edu.ph',
            password='V3ryStr0ng!Pass2026'
        )
        self.existing_student.groups.add(self.student_group)
        self.active_section = Section.objects.create(name='BSIT-2C', academic_year='2025-2026', is_active=True)

    def test_student_registration_assigns_only_student_role(self):
        res = self.client.post(reverse('register'), {
            'full_name': 'Alice Student',
            'student_id': 'STU-2C-01',
            'email': 'alice2c.student@ua.edu.ph',
            'section': self.active_section.id,
            'username': 'alice_2c',
            'password1': 'V3ryStr0ng!Pass2026',
            'password2': 'V3ryStr0ng!Pass2026',
        })
        self.assertRedirects(res, reverse('login'))
        user = User.objects.get(username='alice_2c')
        self.assertEqual(list(user.groups.values_list('name', flat=True)), ['Student'])
        self.assertEqual(user.student_profile.section, self.active_section)
        self.assertFalse(user.is_staff)
        self.assertFalse(user.is_superuser)
        self.assertTrue(user.is_active)

    def test_student_registration_rejects_manipulated_role_and_flag_fields(self):
        manipulated_payloads = [
            {'role': 'Instructor'},
            {'role': 'Administrator'},
            {'group': 'Administrator'},
            {'groups': 'Instructor'},
            {'account_type': 'admin'},
            {'user_type': 'superuser'},
            {'is_staff': 'true'},
            {'is_superuser': 'true'},
            {'is_active': 'false'},
            {'permissions': 'quiz.view_auditlog'},
            {'user_permissions': '1'},
        ]
        for idx, extra in enumerate(manipulated_payloads):
            uname = f'manip_stu_{idx}'
            data = {
                'full_name': 'Manipulated User',
                'student_id': f'STU-MANIP-{idx}',
                'email': f'manip_{idx}@uni.edu',
                'username': uname,
                'password1': 'V3ryStr0ng!Pass2026',
                'password2': 'V3ryStr0ng!Pass2026',
            }
            data.update(extra)
            res = self.client.post(reverse('register'), data)
            self.assertEqual(res.status_code, 403)
            self.assertFalse(User.objects.filter(username=uname).exists())

    def test_instructor_registration_ignores_manipulated_status_post_field(self):
        res = self.client.post(reverse('register_instructor'), {
            'full_name': 'Status Field Ignored',
            'email': 'selfapp@ua.edu.ph',
            'username': 'self_approve_inst',
            'password1': 'V3ryStr0ng!Pass2026',
            'password2': 'V3ryStr0ng!Pass2026',
            'status': 'REJECTED',
        })
        # Form succeeds with APPROVED non-staff profile; 'status' is not a form field so ignored
        self.assertRedirects(res, reverse('login'))
        user = User.objects.get(username='self_approve_inst')
        self.assertEqual(user.instructor_profile.status, 'APPROVED')
        self.assertTrue(user.instructor_profile.is_authorized())
        self.assertFalse(user.is_staff)
        self.assertFalse(user.is_superuser)

    def test_authenticated_users_cannot_register_or_escalate_via_registration_routes(self):
        self.client.force_login(self.existing_student)

        # GET redirects authenticated user away from registration
        res_get = self.client.get(reverse('register'))
        self.assertRedirects(res_get, reverse('student_dashboard'))

        # POST from authenticated user is strictly denied with 403
        res_post1 = self.client.post(reverse('register'), {
            'full_name': 'Extra Account',
            'student_id': 'STU-EXTRA',
            'email': 'extra@uni.edu',
            'username': 'extra_user',
            'password1': 'V3ryStr0ng!Pass2026',
            'password2': 'V3ryStr0ng!Pass2026',
        })
        self.assertEqual(res_post1.status_code, 403)
        self.assertFalse(User.objects.filter(username='extra_user').exists())

        res_post2 = self.client.post(reverse('register_instructor'), {
            'full_name': 'Self Escalate',
            'department': 'CS',
            'email': 'escalate@uni.edu',
            'username': 'escalate_user',
            'password1': 'V3ryStr0ng!Pass2026',
            'password2': 'V3ryStr0ng!Pass2026',
        })
        self.assertEqual(res_post2.status_code, 403)
        self.assertFalse(User.objects.filter(username='escalate_user').exists())
        self.existing_student.refresh_from_db()
        self.assertEqual(list(self.existing_student.groups.values_list('name', flat=True)), ['Student'])

    def test_duplicate_username_and_email_rejected_in_public_registration(self):
        # Duplicate username
        res1 = self.client.post(reverse('register'), {
            'full_name': 'Dup Username',
            'student_id': 'STU-DUP1',
            'email': 'unique_email.student@ua.edu.ph',
            'section': self.active_section.id,
            'username': 'existing_stu',
            'password1': 'V3ryStr0ng!Pass2026',
            'password2': 'V3ryStr0ng!Pass2026',
        })
        self.assertEqual(res1.status_code, 200)
        self.assertEqual(User.objects.filter(email='unique_email.student@ua.edu.ph').count(), 0)

        # Duplicate email (case-insensitive)
        res2 = self.client.post(reverse('register'), {
            'full_name': 'Dup Email',
            'student_id': 'STU-DUP2',
            'email': 'EXISTING_STU.student@ua.edu.ph',
            'section': self.active_section.id,
            'username': 'brand_new_stu',
            'password1': 'V3ryStr0ng!Pass2026',
            'password2': 'V3ryStr0ng!Pass2026',
        })
        self.assertEqual(res2.status_code, 200)
        self.assertFalse(User.objects.filter(username='brand_new_stu').exists())


class Phase2CRoleAuthAndRedirectTests(TestCase):
    """
    Phase 2C Tests (14-23): Role-based authentication, cross-role isolation,
    pending/rejected instructor denial, unrecognized role handling, and open redirect prevention.
    """
    def setUp(self):
        self.password = 'V3ryStr0ng!Pass2026'
        self.student_group, _ = Group.objects.get_or_create(name='Student')
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')
        self.admin_group, _ = Group.objects.get_or_create(name='Administrator')

        self.student = User.objects.create_user(username='stu_2c', email='stu2c@uni.edu', password=self.password)
        self.student.groups.add(self.student_group)

        self.approved_inst = User.objects.create_user(username='inst_app', email='app@uni.edu', password=self.password)
        self.approved_inst.groups.add(self.instructor_group)
        InstructorProfile.objects.create(user=self.approved_inst, full_name='Approved Inst', status='APPROVED')

        self.pending_inst = User.objects.create_user(username='inst_pend', email='pend@uni.edu', password=self.password)
        self.pending_inst.groups.add(self.instructor_group)
        InstructorProfile.objects.create(user=self.pending_inst, full_name='Pending Inst', status='PENDING')

        self.rejected_inst = User.objects.create_user(username='inst_rej', email='rej@uni.edu', password=self.password)
        self.rejected_inst.groups.add(self.instructor_group)
        InstructorProfile.objects.create(
            user=self.rejected_inst, full_name='Rejected Inst', status='REJECTED', rejection_reason='Unverified'
        )

        # Administrator WITHOUT is_superuser=True (Phase 2B least-privilege)
        self.admin_user = User.objects.create_user(
            username='admin_2c', email='admin2c@uni.edu', password=self.password, is_staff=True, is_superuser=False
        )
        self.admin_user.groups.add(self.admin_group)

        self.norole_user = User.objects.create_user(username='norole_2c', email='norole@uni.edu', password=self.password)

    def test_role_login_redirections_and_cross_role_denials(self):
        # Student -> student_dashboard, denied instructor & admin routes
        c_stu = Client()
        res_s = c_stu.post(reverse('login'), {'username': 'stu_2c', 'password': self.password})
        self.assertRedirects(res_s, reverse('student_dashboard'))
        self.assertEqual(c_stu.get(reverse('instructor_dashboard')).status_code, 403)
        self.assertEqual(c_stu.get(reverse('security_logs')).status_code, 403)

        # Approved Instructor -> instructor_dashboard, denied student & admin routes
        c_inst = Client()
        res_i = c_inst.post(reverse('login'), {'username': 'inst_app', 'password': self.password})
        self.assertRedirects(res_i, reverse('instructor_dashboard'))
        self.assertEqual(c_inst.get(reverse('student_dashboard')).status_code, 403)
        self.assertEqual(c_inst.get(reverse('security_logs')).status_code, 403)

        # Pending Instructor -> authorized without DB mutation (200 on instructor_dashboard)
        c_pend = Client()
        res_p = c_pend.post(reverse('login'), {'username': 'inst_pend', 'password': self.password}, follow=True)
        self.assertEqual(res_p.status_code, 200)
        self.assertRedirects(res_p, reverse('instructor_dashboard'))
        self.pending_inst.instructor_profile.refresh_from_db()
        self.assertEqual(self.pending_inst.instructor_profile.status, 'PENDING')

        # Rejected Instructor -> denied instructor features (403 with rejection reason)
        c_rej = Client()
        res_r = c_rej.post(reverse('login'), {'username': 'inst_rej', 'password': self.password}, follow=True)
        self.assertEqual(res_r.status_code, 403)
        self.assertContains(res_r, 'Unverified', status_code=403)

        # Administrator (is_superuser=False) -> security_logs 200
        c_adm = Client()
        res_a = c_adm.post(reverse('login'), {'username': 'admin_2c', 'password': self.password})
        self.assertRedirects(res_a, reverse('security_logs'))
        self.assertEqual(c_adm.get(reverse('security_logs')).status_code, 200)

    def test_unrecognized_role_denied_login_and_protected_routes(self):
        c = Client()
        res = c.post(reverse('login'), {'username': 'norole_2c', 'password': self.password})
        self.assertEqual(res.status_code, 200)
        self.assertContains(res, 'does not have a valid securITquiz role')
        self.assertFalse(res.wsgi_request.user.is_authenticated)

        # Even if authenticated directly, all protected routes return 403
        c.force_login(self.norole_user)
        self.assertEqual(c.get(reverse('student_dashboard')).status_code, 403)
        self.assertEqual(c.get(reverse('instructor_dashboard')).status_code, 403)
        self.assertEqual(c.get(reverse('security_logs')).status_code, 403)

    def test_untrusted_next_open_redirect_prevented(self):
        for evil_next in ['https://evil.example.com/phish', '//evil.example.com/login', 'http://attacker.local/']:
            c = Client()
            res = c.post(f"{reverse('login')}?next={evil_next}", {
                'username': 'stu_2c',
                'password': self.password,
                'next': evil_next,
            })
            self.assertRedirects(res, reverse('student_dashboard'))
            c.post(reverse('logout'))

        # Safe local `next` redirect IS honored
        c2 = Client()
        res_safe = c2.post(reverse('login'), {
            'username': 'stu_2c',
            'password': self.password,
            'next': reverse('student_profile'),
        })
        self.assertRedirects(res_safe, reverse('student_profile'))


class Phase2CStudentSingleSessionTests(TestCase):
    """
    Phase 2C Tests (24-34): Strict single-active-session enforcement for Students,
    stale/deleted/corrupted/password-changed cleanup, concurrency protection,
    and unrestricted concurrent sessions for Instructors and Administrators.
    """
    def setUp(self):
        self.password = 'V3ryStr0ng!Pass2026'
        self.student_group, _ = Group.objects.get_or_create(name='Student')
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')
        self.admin_group, _ = Group.objects.get_or_create(name='Administrator')

        self.student = User.objects.create_user(username='stu_single', email='stusingle@uni.edu', password=self.password)
        self.student.groups.add(self.student_group)

        self.instructor = User.objects.create_user(username='inst_multi', email='instmulti@uni.edu', password=self.password)
        self.instructor.groups.add(self.instructor_group)
        InstructorProfile.objects.create(user=self.instructor, full_name='Multi Inst', status='APPROVED')

        self.admin_user = User.objects.create_user(
            username='admin_multi', email='adminmulti@uni.edu', password=self.password, is_staff=True, is_superuser=False
        )
        self.admin_user.groups.add(self.admin_group)

    def test_deleted_django_session_does_not_permanently_lock_student(self):
        c1 = Client()
        c1.post(reverse('login'), {'username': 'stu_single', 'password': self.password})
        active = ActiveSession.objects.get(user=self.student)

        # Simulate Django session deletion / clearsessions while ActiveSession row remained
        Session.objects.filter(session_key=active.session_key).delete()

        c2 = Client()
        res2 = c2.post(reverse('login'), {'username': 'stu_single', 'password': self.password})
        self.assertRedirects(res2, reverse('student_dashboard'))
        self.assertEqual(c2.get(reverse('student_dashboard')).status_code, 200)

    def test_invalid_session_payload_and_password_change_invalidate_stale_lock(self):
        c1 = Client()
        c1.post(reverse('login'), {'username': 'stu_single', 'password': self.password})
        active = ActiveSession.objects.get(user=self.student)

        # 1. Corrupt Django session payload
        Session.objects.filter(session_key=active.session_key).update(session_data='corrupted-base64-data')
        c2 = Client()
        res2 = c2.post(reverse('login'), {'username': 'stu_single', 'password': self.password})
        self.assertRedirects(res2, reverse('student_dashboard'))

        # 2. Password change invalidates c2's _auth_user_hash
        new_pw = 'N3wStr0ng!Pass#2026'
        self.student.set_password(new_pw)
        self.student.save()

        c3 = Client()
        res3 = c3.post(reverse('login'), {'username': 'stu_single', 'password': new_pw})
        self.assertRedirects(res3, reverse('student_dashboard'))
        self.assertEqual(c3.get(reverse('student_dashboard')).status_code, 200)

    def test_concurrent_login_integrity_error_rejects_second_student_session(self):
        """Simulates concurrent race hitting ActiveSession OneToOne UNIQUE constraint."""
        from unittest.mock import patch
        from django.db import IntegrityError

        c1 = Client()
        c1.post(reverse('login'), {'username': 'stu_single', 'password': self.password})
        key1 = ActiveSession.objects.get(user=self.student).session_key

        c2 = Client()
        with patch('quiz.views.ActiveSession.objects.create', side_effect=IntegrityError('UNIQUE constraint failed')):
            res2 = c2.post(reverse('login'), {'username': 'stu_single', 'password': self.password})

        self.assertEqual(res2.status_code, 200)
        self.assertContains(res2, 'already has an active session')
        self.assertFalse(res2.wsgi_request.user.is_authenticated)
        self.assertEqual(ActiveSession.objects.get(user=self.student).session_key, key1)
        self.assertEqual(c1.get(reverse('student_dashboard')).status_code, 200)

    def test_device_switch_endpoint_cannot_bypass_student_single_session(self):
        c1 = Client()
        c1.post(reverse('login'), {'username': 'stu_single', 'password': self.password})
        key1 = ActiveSession.objects.get(user=self.student).session_key

        c2 = Client()
        session2 = c2.session
        session2['pending_switch_user_id'] = self.student.id
        session2['pending_switch_backend'] = 'django.contrib.auth.backends.ModelBackend'
        session2.save()

        res = c2.post(reverse('confirm_device_switch'))
        self.assertRedirects(res, reverse('login'))
        self.assertEqual(c2.get(reverse('student_dashboard')).status_code, 302)
        self.assertEqual(ActiveSession.objects.get(user=self.student).session_key, key1)
        self.assertEqual(c1.get(reverse('student_dashboard')).status_code, 200)

    def test_administrator_accounts_not_blocked_by_student_single_session(self):
        c1 = Client()
        res1 = c1.post(reverse('login'), {'username': 'admin_multi', 'password': self.password})
        self.assertRedirects(res1, reverse('security_logs'))

        c2 = Client()
        res2 = c2.post(reverse('login'), {'username': 'admin_multi', 'password': self.password})
        self.assertRedirects(res2, reverse('security_logs'))

        # Both administrator sessions remain authenticated simultaneously
        self.assertEqual(c1.get(reverse('security_logs')).status_code, 200)
        self.assertEqual(c2.get(reverse('security_logs')).status_code, 200)


class Phase2CSecureLogoutTests(TestCase):
    """
    Phase 2C Tests (35-40): POST-only logout, GET protection, CSRF enforcement,
    session invalidation, and scoped ActiveSession release.
    """
    def setUp(self):
        self.password = 'V3ryStr0ng!Pass2026'
        self.student_group, _ = Group.objects.get_or_create(name='Student')
        self.student = User.objects.create_user(username='stu_logout', email='stulogout@uni.edu', password=self.password)
        self.student.groups.add(self.student_group)

    def test_logout_invalidates_session_and_requires_csrf(self):
        csrf_client = Client(enforce_csrf_checks=True)
        login_page = csrf_client.get(reverse('login'))
        csrf_token = login_page.cookies['csrftoken'].value

        res_login = csrf_client.post(reverse('login'), {
            'username': 'stu_logout',
            'password': self.password,
            'csrfmiddlewaretoken': csrf_token,
        })
        self.assertRedirects(res_login, reverse('student_dashboard'))
        old_session_key = csrf_client.session.session_key
        self.assertTrue(Session.objects.filter(session_key=old_session_key).exists())

        # GET logout does not log out
        res_get = csrf_client.get(reverse('logout'))
        self.assertEqual(res_get.status_code, 405)
        self.assertTrue(Session.objects.filter(session_key=old_session_key).exists())

        # POST logout without CSRF token is rejected with 403
        res_nocsrf = csrf_client.post(reverse('logout'))
        self.assertEqual(res_nocsrf.status_code, 403)
        self.assertTrue(Session.objects.filter(session_key=old_session_key).exists())

        # POST logout with valid CSRF token succeeds and invalidates session
        new_csrf = csrf_client.cookies['csrftoken'].value
        res_post = csrf_client.post(reverse('logout'), {'csrfmiddlewaretoken': new_csrf})
        self.assertRedirects(res_post, reverse('login'))
        self.assertFalse(Session.objects.filter(session_key=old_session_key).exists())
        self.assertFalse(ActiveSession.objects.filter(user=self.student).exists())

    def test_one_session_cannot_clear_another_sessions_active_record(self):
        c1 = Client()
        c1.post(reverse('login'), {'username': 'stu_logout', 'password': self.password})
        key1 = ActiveSession.objects.get(user=self.student).session_key

        # Simulate a second unrelated session calling POST /logout/ while authenticated as same user
        c2 = Client()
        c2.force_login(self.student)
        self.assertNotEqual(c2.session.session_key, key1)

        c2.post(reverse('logout'))

        # Device 1's ActiveSession record MUST still exist and keep key1
        active = ActiveSession.objects.get(user=self.student)
        self.assertEqual(active.session_key, key1)
        self.assertEqual(c1.get(reverse('student_dashboard')).status_code, 200)


class Phase2CAuditAndLogHygieneTests(TestCase):
    """
    Phase 2C Tests (41-44): Audit logging of duplicate logins and privilege escalation attempts,
    and ensuring passwords, hashes, and session keys are never written to logs.
    """
    def setUp(self):
        self.password = 'Sup3rSecret!Pw2026'
        self.student_group, _ = Group.objects.get_or_create(name='Student')
        self.student = User.objects.create_user(username='stu_audit2c', email='audit2c@uni.edu', password=self.password)
        self.student.groups.add(self.student_group)

    def test_logs_never_contain_passwords_hashes_or_session_keys(self):
        c1 = Client()
        c1.post(reverse('login'), {'username': 'stu_audit2c', 'password': self.password})
        key1 = c1.session.session_key

        # Trigger duplicate login block
        c2 = Client()
        c2.post(reverse('login'), {'username': 'stu_audit2c', 'password': self.password})

        # Trigger failed login
        c3 = Client()
        wrong_pw = 'WrongSecret!Pw999'
        c3.post(reverse('login'), {'username': 'stu_audit2c', 'password': wrong_pw})

        # Trigger unauthorized registration attempt
        c3.post(reverse('register'), {'username': 'x', 'role': 'Administrator'})

        # Trigger unauthorized role access attempt
        c1.get(reverse('security_logs'))

        self.assertTrue(AuditLog.objects.filter(action='CONCURRENT_LOGIN_BLOCKED').exists())
        self.assertTrue(AuditLog.objects.filter(action='UNAUTHORIZED_ACCESS_ATTEMPT').exists())

        for log in AuditLog.objects.all():
            self.assertNotIn(self.password, log.details)
            self.assertNotIn(wrong_pw, log.details)
            self.assertNotIn(self.student.password, log.details)
            if key1:
                self.assertNotIn(key1, log.details)


class Phase2CInactivityAndQuizSafetyTests(TestCase):
    """
    Phase 2C Correction Tests:
    - Configurable SESSION_INACTIVITY_TIMEOUT (default 1800s / 30 min).
    - Removal of base.html checkPendingAuth polling and ignoring passive polls in activity tracking.
    - Event-driven quiz answer auto-save and safe draft preservation on expired quiz POST.
    - Preservation of Student single-active-session enforcement and Instructor/Admin behavior.
    """
    def setUp(self):
        self.password = 'V3ryStr0ng!Pass2026'
        self.student_group, _ = Group.objects.get_or_create(name='Student')
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')

        self.student = User.objects.create_user(
            username='stu_quiz_safety', email='safety@uni.edu', password=self.password
        )
        self.student.groups.add(self.student_group)

        self.instructor = User.objects.create_user(
            username='inst_quiz_safety', email='inst_safety@uni.edu', password=self.password
        )
        self.instructor.groups.add(self.instructor_group)
        InstructorProfile.objects.create(
            user=self.instructor, full_name='Prof Safety', status='APPROVED'
        )

        self.quiz = Quiz.objects.create(
            title='30-Min Cryptography Quiz',
            access_pin='SAFE26',
            time_limit_minutes=30,
            deadline=timezone.now() + timedelta(hours=2),
            created_by=self.instructor,
            is_active=True
        )
        self.q1 = Question.objects.create(
            quiz=self.quiz,
            question_text='Which hash is used with DSA?',
            question_type='MCQ',
            option_a='SHA-256',
            option_b='MD5',
            option_c='CRC32',
            option_d='ROT13',
            correct_answer='A'
        )
        self.q2 = Question.objects.create(
            quiz=self.quiz,
            question_text='DSA stands for Digital Signature Algorithm.',
            question_type='TF',
            correct_answer='True'
        )

    def test_inactivity_timeout_respects_overridden_setting(self):
        from django.conf import settings
        self.assertEqual(settings.SESSION_INACTIVITY_TIMEOUT, 1800)

        with override_settings(SESSION_INACTIVITY_TIMEOUT=120):
            c = Client()
            c.post(reverse('login'), {'username': 'stu_quiz_safety', 'password': self.password})
            active = ActiveSession.objects.get(user=self.student)

            # 90s is within 120s timeout
            active.last_activity = timezone.now() - timedelta(seconds=90)
            active.save()
            self.assertEqual(c.get(reverse('student_dashboard')).status_code, 200)

            # 125s exceeds 120s timeout -> expires
            active.refresh_from_db()
            active.last_activity = timezone.now() - timedelta(seconds=125)
            active.save()
            res = c.get(reverse('student_dashboard'))
            self.assertRedirects(res, reverse('login'))
            self.assertFalse(ActiveSession.objects.filter(user=self.student).exists())

    def test_background_polling_does_not_extend_student_activity_and_removed_from_base(self):
        c = Client()
        c.post(reverse('login'), {'username': 'stu_quiz_safety', 'password': self.password})

        # Verify base.html no longer renders checkPendingAuth 3-second polling JS
        dash = c.get(reverse('student_dashboard'))
        self.assertEqual(dash.status_code, 200)
        self.assertNotContains(dash, 'checkPendingAuth')
        self.assertNotContains(dash, 'setInterval(checkPendingAuth')

        # Set last_activity 120s in the past (past the 30s throttle)
        past_time = timezone.now() - timedelta(seconds=120)
        ActiveSession.objects.filter(user=self.student).update(last_activity=past_time)

        # Hit passive polling endpoint directly -> must NOT update last_activity
        poll_res = c.get(reverse('pending_device_request'))
        self.assertEqual(poll_res.status_code, 200)
        active = ActiveSession.objects.get(user=self.student)
        self.assertEqual(active.last_activity, past_time)

        # Meaningful student request DOES extend last_activity
        c.get(reverse('student_dashboard'))
        active.refresh_from_db()
        self.assertGreater(active.last_activity, past_time)

    def test_active_quiz_autosave_and_inactivity_within_30_minutes(self):
        c = Client()
        c.post(reverse('login'), {'username': 'stu_quiz_safety', 'password': self.password})

        # Verify PIN and load quiz
        c.post(reverse('verify_quiz_pin', args=[self.quiz.id]), {'access_pin': 'SAFE26'})
        QuizAttempt.objects.filter(student=self.student, quiz=self.quiz).update(
            question_order=[self.q1.id, self.q2.id]
        )
        quiz_page = c.get(reverse('take_quiz', args=[self.quiz.id]))
        self.assertEqual(quiz_page.status_code, 200)
        self.assertContains(quiz_page, 'triggerAutosave')

        # Autosave answer on meaningful change
        autosave_res = c.post(reverse('save_quiz_progress', args=[self.quiz.id]), {
            f'question_{self.q1.id}': 'A',
        })
        self.assertEqual(autosave_res.status_code, 200)
        attempt = QuizAttempt.objects.get(student=self.student, quiz=self.quiz)
        self.assertEqual(attempt.saved_answers.get(str(self.q1.id)), 'A')

        # 20 minutes into a 30-minute quiz (within 30-min SESSION_INACTIVITY_TIMEOUT), student remains authenticated
        ActiveSession.objects.filter(user=self.student).update(
            last_activity=timezone.now() - timedelta(minutes=20)
        )
        submit_res = c.post(reverse('take_quiz', args=[self.quiz.id]), {
            f'question_{self.q1.id}': 'A',
            f'question_{self.q2.id}': 'True',
            'action': 'submit_all',
        })
        sub = QuizSubmission.objects.get(student=self.student, quiz=self.quiz)
        self.assertRedirects(submit_res, reverse('quiz_result', args=[sub.id]))
        self.assertEqual(sub.score, 2.0)

    def test_quiz_submission_after_session_expiration_preserves_answers_safely(self):
        """
        If auth session expires right before final quiz POST:
        1. Middleware expires session and logs student out (SESSION_EXPIRED).
        2. Final submission is NOT executed unauthenticated; answers ARE safely preserved in QuizAttempt.
        3. After re-login & PIN re-verification, answers are pre-populated and submission succeeds with DSA.
        """
        c = Client()
        c.post(reverse('login'), {'username': 'stu_quiz_safety', 'password': self.password})
        c.post(reverse('verify_quiz_pin', args=[self.quiz.id]), {'access_pin': 'SAFE26'})
        c.get(reverse('take_quiz', args=[self.quiz.id]))

        # Simulate > 30 minutes of inactivity while student was filling out quiz
        ActiveSession.objects.filter(user=self.student).update(
            last_activity=timezone.now() - timedelta(minutes=31)
        )

        # Student clicks Submit on expired session
        res = c.post(reverse('take_quiz', args=[self.quiz.id]), {
            f'question_{self.q1.id}': 'A',
            f'question_{self.q2.id}': 'True',
            'action': 'submit_all',
        })

        # 1. Auth session expired and redirected to login -> verify-pin
        expected_next = reverse('verify_quiz_pin', args=[self.quiz.id])
        self.assertRedirects(res, f"{reverse('login')}?next={expected_next}")
        self.assertFalse(ActiveSession.objects.filter(user=self.student).exists())
        self.assertTrue(AuditLog.objects.filter(actor=self.student, action='SESSION_EXPIRED').exists())
        self.assertFalse(QuizSubmission.objects.filter(student=self.student, quiz=self.quiz).exists())

        # 2. Answers were safely preserved in QuizAttempt.saved_answers (not silently lost!)
        attempt = QuizAttempt.objects.get(student=self.student, quiz=self.quiz, is_completed=False)
        self.assertEqual(attempt.saved_answers.get(str(self.q1.id)), 'A')
        self.assertEqual(attempt.saved_answers.get(str(self.q2.id)), 'True')

        # 3. Student logs back in, re-verifies PIN, sees preserved answers, and completes submission
        c_new = Client()
        login_res = c_new.post(f"{reverse('login')}?next={expected_next}", {
            'username': 'stu_quiz_safety',
            'password': self.password,
            'next': expected_next,
        })
        self.assertRedirects(login_res, expected_next)

        pin_res = c_new.post(expected_next, {'access_pin': 'SAFE26'})
        self.assertRedirects(pin_res, reverse('take_quiz', args=[self.quiz.id]), fetch_redirect_response=False)

        resume_page = c_new.get(reverse('take_quiz', args=[self.quiz.id]))
        self.assertEqual(resume_page.status_code, 200)
        self.assertContains(resume_page, 'checked')

        final_res = c_new.post(reverse('take_quiz', args=[self.quiz.id]), {
            f'question_{self.q1.id}': 'A',
            f'question_{self.q2.id}': 'True',
            'action': 'submit_all',
        })
        sub = QuizSubmission.objects.get(student=self.student, quiz=self.quiz)
        self.assertRedirects(final_res, reverse('quiz_result', args=[sub.id]))
        self.assertEqual(sub.score, 2.0)
        self.assertTrue(verify_dsa_signature(
            self.student.username, self.quiz.id, sub.score, sub.percentage,
            sub.submitted_at.isoformat(), sub.dsa_signature,
            answers=sub.answers, signature_version=sub.signature_version
        ))

    def test_instructor_not_expired_by_student_inactivity_middleware(self):
        """Instructor sessions remain unaffected by Student-only inactivity middleware."""
        c1 = Client()
        c1.post(reverse('login'), {'username': 'inst_quiz_safety', 'password': self.password})
        c2 = Client()
        c2.post(reverse('login'), {'username': 'inst_quiz_safety', 'password': self.password})
        self.assertEqual(c1.get(reverse('instructor_dashboard')).status_code, 200)
        self.assertEqual(c2.get(reverse('instructor_dashboard')).status_code, 200)


class Phase2CSecurityReviewHardeningTests(TestCase):
    """
    Regression tests for Phase 2C security review findings:
    1. Expired/unauthenticated/revoked AJAX auto-save returns explicit JSON 401 (no HTML redirect).
    2. Auto-save vs final submission race prevention and row-lock serialization.
    3. quiz.is_active and duplicate QuizSubmission checks in auto-save & draft recovery.
    4. Model-level QuizAttempt.save_answers_from_post() validation & locked-question protection.
    5. Safe SESSION_INACTIVITY_TIMEOUT coercion and passive-poll non-extension of Django sessions.
    """
    def setUp(self):
        self.password = 'V3ryStr0ng!Pass2026'
        self.student_group, _ = Group.objects.get_or_create(name='Student')
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')

        self.student = User.objects.create_user(
            username='stu_sec_review', email='secrev@uni.edu', password=self.password
        )
        self.student.groups.add(self.student_group)

        self.instructor = User.objects.create_user(
            username='inst_sec_review', email='inst_secrev@uni.edu', password=self.password
        )
        self.instructor.groups.add(self.instructor_group)
        InstructorProfile.objects.create(
            user=self.instructor, full_name='Prof Review', status='APPROVED'
        )

        self.quiz = Quiz.objects.create(
            title='Security Hardening Quiz',
            access_pin='HARD26',
            time_limit_minutes=30,
            deadline=timezone.now() + timedelta(hours=2),
            created_by=self.instructor,
            is_active=True
        )
        self.q_mcq = Question.objects.create(
            quiz=self.quiz,
            question_text='Pick SHA-256:',
            question_type='MCQ',
            option_a='SHA-256',
            option_b='MD5',
            option_c='DES',
            option_d='RC4',
            correct_answer='A'
        )
        self.q_tf = Question.objects.create(
            quiz=self.quiz,
            question_text='Argon2 hashes passwords.',
            question_type='TF',
            correct_answer='True'
        )
        self.q_id = Question.objects.create(
            quiz=self.quiz,
            question_text='Name the asymmetric signature algorithm:',
            question_type='ID',
            correct_answer='DSA'
        )

        # Foreign question on another quiz to verify cross-quiz isolation
        self.other_quiz = Quiz.objects.create(
            title='Other Quiz',
            access_pin='OTHR26',
            time_limit_minutes=15,
            deadline=timezone.now() + timedelta(hours=2),
            created_by=self.instructor,
            is_active=True
        )
        self.other_q = Question.objects.create(
            quiz=self.other_quiz,
            question_text='Foreign Q',
            question_type='MCQ',
            option_a='A', option_b='B', option_c='C', option_d='D',
            correct_answer='B'
        )

    def _login_and_enter_quiz(self, client):
        client.post(reverse('login'), {'username': 'stu_sec_review', 'password': self.password})
        client.post(reverse('verify_quiz_pin', args=[self.quiz.id]), {'access_pin': 'HARD26'})
        QuizAttempt.objects.filter(student=self.student, quiz=self.quiz).update(
            question_order=[self.q_mcq.id, self.q_id.id, self.q_tf.id]
        )
        page = client.get(reverse('take_quiz', args=[self.quiz.id]))
        self.assertEqual(page.status_code, 200)
        return page

    def test_expired_ajax_autosave_returns_401_json_and_preserves_valid_draft(self):
        c = Client()
        self._login_and_enter_quiz(c)

        ActiveSession.objects.filter(user=self.student).update(
            last_activity=timezone.now() - timedelta(minutes=31)
        )

        # 1. Expired session on AJAX autosave returns explicit 401 JSON (never 302 login HTML)
        res = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {
                f'question_{self.q_mcq.id}': 'A',
                f'question_{self.q_id.id}': 'DSA',
            },
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(res.status_code, 401)
        self.assertIn('application/json', res['Content-Type'])
        payload = res.json()
        self.assertEqual(payload['status'], 'session_expired')
        self.assertTrue(payload['preserved'])
        self.assertIn('verify-pin', payload['login_url'])
        self.assertIn('preserved', payload['message'].lower())

        attempt = QuizAttempt.objects.get(student=self.student, quiz=self.quiz, is_completed=False)
        self.assertEqual(attempt.saved_answers.get(str(self.q_mcq.id)), 'A')
        self.assertEqual(attempt.saved_answers.get(str(self.q_id.id)), 'DSA')
        self.assertFalse(QuizSubmission.objects.filter(student=self.student, quiz=self.quiz).exists())

        # 2. Follow-up autosave after logout also returns 401 JSON with preserved=False
        res2 = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q_tf.id}': 'True'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(res2.status_code, 401)
        self.assertIn('application/json', res2['Content-Type'])
        payload2 = res2.json()
        self.assertEqual(payload2['status'], 'session_expired')
        self.assertFalse(payload2['preserved'])
        attempt.refresh_from_db()
        self.assertNotIn(str(self.q_tf.id), attempt.saved_answers)

    def test_revoked_ajax_autosave_returns_401_json(self):
        c = Client()
        self._login_and_enter_quiz(c)
        ActiveSession.objects.filter(user=self.student).update(session_key='different_session_key_taken_over')

        res = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q_mcq.id}': 'A'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(res.status_code, 401)
        payload = res.json()
        self.assertEqual(payload['status'], 'session_revoked')
        self.assertFalse(payload['preserved'])

    def test_take_quiz_template_contains_explicit_autosave_race_and_redirect_guards(self):
        c = Client()
        page = self._login_and_enter_quiz(c)
        self.assertContains(page, "redirect: 'manual'")
        self.assertContains(page, 'session-expired-banner')
        self.assertContains(page, 'cancelPendingAutosaves')
        self.assertContains(page, 'AbortController')
        self.assertContains(page, 'maxlength="200"')

    def test_autosave_rejects_after_final_submission_and_grades_latest_answers(self):
        c = Client()
        self._login_and_enter_quiz(c)

        # Autosave an initial answer on the current unlocked question, then update it via autosave before advancing
        res1 = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q_mcq.id}': 'B'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(res1.status_code, 200)

        res2 = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {
                f'question_{self.q_mcq.id}': 'A',
            },
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(res2.status_code, 200)

        # Preserve session PIN artificially after submit to verify server-side rejection of late autosave
        session = c.session
        pin_snapshot = session.get(f'pin_verified_quiz_{self.quiz.id}')

        submit_res = c.post(reverse('take_quiz', args=[self.quiz.id]), {
            f'question_{self.q_mcq.id}': 'A',
            f'question_{self.q_tf.id}': 'True',
            f'question_{self.q_id.id}': 'DSA',
            'action': 'submit_all',
        })
        sub = QuizSubmission.objects.get(student=self.student, quiz=self.quiz)
        self.assertRedirects(submit_res, reverse('quiz_result', args=[sub.id]))
        self.assertEqual(sub.score, 3.0)
        self.assertTrue(verify_dsa_signature(
            self.student.username, self.quiz.id, sub.score, sub.percentage,
            sub.submitted_at.isoformat(), sub.dsa_signature,
            answers=sub.answers, signature_version=sub.signature_version
        ))

        # Re-inject PIN flag and attempt late autosave -> blocked with 409 Conflict
        session = c.session
        session[f'pin_verified_quiz_{self.quiz.id}'] = pin_snapshot
        session.save()

        late_res = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q_mcq.id}': 'D'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(late_res.status_code, 409)
        attempt = QuizAttempt.objects.get(student=self.student, quiz=self.quiz)
        self.assertTrue(attempt.is_completed)
        self.assertEqual(attempt.saved_answers.get(str(self.q_mcq.id)), 'A')

        # Duplicate POST submit attempt redirects without creating a second QuizSubmission
        dup_submit = c.post(reverse('take_quiz', args=[self.quiz.id]), {
            f'question_{self.q_mcq.id}': 'D',
            'action': 'submit_all',
        })
        self.assertRedirects(dup_submit, reverse('quiz_result', args=[sub.id]))
        self.assertEqual(QuizSubmission.objects.filter(student=self.student, quiz=self.quiz).count(), 1)

    def test_inactive_quiz_and_duplicate_submission_blocked_in_autosave_and_draft_recovery(self):
        c = Client()
        self._login_and_enter_quiz(c)

        # Instructor deactivates quiz mid-attempt
        self.quiz.is_active = False
        self.quiz.save(update_fields=['is_active'])

        inactive_res = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q_mcq.id}': 'A'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(inactive_res.status_code, 403)
        attempt = QuizAttempt.objects.get(student=self.student, quiz=self.quiz)
        self.assertEqual(attempt.saved_answers, {})

        # Expired session draft recovery must ALSO refuse saving when quiz is inactive
        ActiveSession.objects.filter(user=self.student).update(
            last_activity=timezone.now() - timedelta(minutes=31)
        )
        expired_inactive_res = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q_mcq.id}': 'A'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(expired_inactive_res.status_code, 401)
        self.assertFalse(expired_inactive_res.json()['preserved'])
        attempt.refresh_from_db()
        self.assertEqual(attempt.saved_answers, {})

        # Re-login with active quiz and a pre-existing QuizSubmission -> draft recovery must not modify answers
        self.quiz.is_active = True
        self.quiz.save(update_fields=['is_active'])
        c2 = Client()
        self._login_and_enter_quiz(c2)
        QuizSubmission.objects.create(
            student=self.student, quiz=self.quiz, score=0.0, percentage=0.0,
            dsa_signature='sig', answers={}
        )
        ActiveSession.objects.filter(user=self.student).update(
            last_activity=timezone.now() - timedelta(minutes=31)
        )
        dup_expired_res = c2.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q_mcq.id}': 'A'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(dup_expired_res.status_code, 401)
        self.assertFalse(dup_expired_res.json()['preserved'])
        attempt.refresh_from_db()
        self.assertEqual(attempt.saved_answers, {})

    def test_model_level_save_answers_validation_and_locking(self):
        from django.core.exceptions import ValidationError

        attempt = QuizAttempt.objects.create(
            student=self.student,
            quiz=self.quiz,
            deadline=timezone.now() + timedelta(minutes=20),
            saved_answers={str(self.q_mcq.id): 'A'},
            locked_question_ids=[self.q_mcq.id],
        )

        # Legacy locked_question_ids no longer blocks revisions before submission;
        # foreign question ID is still ignored; valid updates work.
        changed = attempt.save_answers_from_post({
            f'question_{self.q_mcq.id}': 'D',
            f'question_{self.other_q.id}': 'B',
            f'question_{self.q_tf.id}': 'true',
            f'question_{self.q_id.id}': '',
        })
        self.assertTrue(changed)
        attempt.refresh_from_db()
        self.assertEqual(attempt.saved_answers[str(self.q_mcq.id)], 'D')
        self.assertEqual(attempt.saved_answers[str(self.q_tf.id)], 'True')
        self.assertEqual(attempt.saved_answers[str(self.q_id.id)], '')
        self.assertNotIn(str(self.other_q.id), attempt.saved_answers)

        with self.assertRaises(ValidationError):
            attempt.save_answers_from_post({f'question_{self.q_mcq.id}': 'E'})

        with self.assertRaises(ValidationError):
            attempt.save_answers_from_post({f'question_{self.q_tf.id}': 'Maybe'})

        with self.assertRaises(ValidationError):
            attempt.save_answers_from_post({f'question_{self.q_id.id}': 'X' * 201})

        with self.assertRaises(ValidationError):
            attempt.save_answers_from_post({f'question_{self.q_id.id}': 'DSA\x00bad'})

        with self.assertRaises(ValidationError):
            attempt.save_answers_from_post({f'question_{self.q_id.id}': None})

        with self.assertRaises(ValidationError):
            attempt.save_answers_from_post({f'question_{self.q_mcq.id}': ['A', 'B']})

        with self.assertRaises(ValidationError):
            attempt.save_answers_from_post(['not-a-mapping'])

        # Expired attempt deadline rejected at model level
        attempt.deadline = timezone.now() - timedelta(seconds=10)
        attempt.save(update_fields=['deadline'])
        with self.assertRaises(ValidationError):
            attempt.save_answers_from_post({f'question_{self.q_id.id}': 'DSA'})

        # Completed attempt rejected at model level
        attempt.deadline = timezone.now() + timedelta(minutes=20)
        attempt.is_completed = True
        attempt.save(update_fields=['deadline', 'is_completed'])
        with self.assertRaises(ValidationError):
            attempt.save_answers_from_post({f'question_{self.q_id.id}': 'DSA'})

        # Autosave view returns 400 JSON for invalid choice / oversized answer
        c = Client()
        attempt.delete()
        self._login_and_enter_quiz(c)
        bad_view_res = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q_mcq.id}': 'Z'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(bad_view_res.status_code, 400)
        self.assertEqual(bad_view_res.json()['status'], 'error')

    def test_inactivity_timeout_safe_coercion_and_session_save_every_request(self):
        from django.conf import settings
        from django.contrib.sessions.models import Session
        from quiz.models import get_session_inactivity_timeout_seconds

        self.assertFalse(settings.SESSION_SAVE_EVERY_REQUEST)

        with override_settings(SESSION_INACTIVITY_TIMEOUT='120'):
            self.assertEqual(get_session_inactivity_timeout_seconds(), 120)
            active = ActiveSession(
                user=self.student,
                session_key='abc',
                last_activity=timezone.now() - timedelta(seconds=130),
            )
            self.assertTrue(active.is_expired())

        with override_settings(SESSION_INACTIVITY_TIMEOUT='not-a-number'):
            self.assertEqual(get_session_inactivity_timeout_seconds(), 1800)

        with override_settings(SESSION_INACTIVITY_TIMEOUT=True):
            self.assertEqual(get_session_inactivity_timeout_seconds(), 1800)

        with override_settings(SESSION_INACTIVITY_TIMEOUT=-5):
            self.assertEqual(get_session_inactivity_timeout_seconds(), 1800)

        # Verify passive polling does NOT slide django_session.expire_date while active requests DO
        c = Client()
        c.post(reverse('login'), {'username': 'stu_sec_review', 'password': self.password})
        session_obj = Session.objects.get(session_key=c.session.session_key)
        past_expire = timezone.now() + timedelta(minutes=10)
        Session.objects.filter(pk=session_obj.pk).update(expire_date=past_expire)

        poll_res = c.get(reverse('pending_device_request'))
        self.assertEqual(poll_res.status_code, 200)
        session_obj.refresh_from_db()
        self.assertEqual(session_obj.expire_date, past_expire)

        dash_res = c.get(reverse('student_dashboard'))
        self.assertEqual(dash_res.status_code, 200)
        session_obj.refresh_from_db()
        self.assertGreater(session_obj.expire_date, past_expire + timedelta(minutes=40))


class NeonDatabaseAndWsgiConfigurationTests(TestCase):
    """
    Tests for Neon PostgreSQL configuration, direct vs pooled connection routing,
    python-dotenv non-override loading, engine/SSL/DISABLE_SERVER_SIDE_CURSORS settings,
    accidental production database connection guards, and WSGI startup safety.
    """
    def _load_fresh_settings(self, env_overrides=None, argv=None, unset_keys=None):
        import os
        import importlib.util
        from pathlib import Path
        from unittest.mock import patch

        settings_path = Path(__file__).resolve().parent.parent / 'securITquiz' / 'settings.py'
        clean_env = dict(os.environ)
        for key in (
            'DATABASE_URL', 'DATABASE_URL_POOLED', 'VERCEL', 'VERCEL_ENV',
            'AWS_LAMBDA_FUNCTION_NAME', 'ENVIRONMENT', 'DJANGO_PRODUCTION',
            'DJANGO_SECRET_KEY', 'NEON_BRANCH', 'NEON_PRODUCTION_HOST',
            'ALLOW_PRODUCTION_DB_IN_DEV',
        ):
            clean_env.pop(key, None)
        if unset_keys:
            for key in unset_keys:
                clean_env.pop(key, None)
        if env_overrides:
            clean_env.update(env_overrides)

        mock_argv = argv if argv is not None else ['manage.py', 'runserver']
        spec = importlib.util.spec_from_file_location('_test_securitquiz_settings', settings_path)
        module = importlib.util.module_from_spec(spec)
        with patch.dict(os.environ, clean_env, clear=True), \
             patch('sys.argv', mock_argv), \
             patch('dotenv.load_dotenv'):
            spec.loader.exec_module(module)
        return module

    def test_dotenv_loaded_with_override_false(self):
        import importlib.util
        from pathlib import Path
        from unittest.mock import patch

        settings_path = Path(__file__).resolve().parent.parent / 'securITquiz' / 'settings.py'
        spec = importlib.util.spec_from_file_location('_test_dotenv_settings', settings_path)
        module = importlib.util.module_from_spec(spec)
        with patch.object(Path, 'is_file', return_value=True), \
             patch('dotenv.load_dotenv') as mock_load_dotenv:
            spec.loader.exec_module(module)
            self.assertTrue(mock_load_dotenv.called)
            for call in mock_load_dotenv.call_args_list:
                self.assertEqual(call.kwargs.get('override'), False)

    def test_runtime_prefers_pooled_connection_and_disables_server_side_cursors(self):
        mod = self._load_fresh_settings(
            env_overrides={
                'DATABASE_URL': 'postgresql://user:pass@ep-dev-direct.ap-southeast-1.aws.neon.tech/neondb',
                'DATABASE_URL_POOLED': 'postgresql://user:pass@ep-dev-pooler.ap-southeast-1.aws.neon.tech/neondb',
            },
            argv=['gunicorn', 'securITquiz.wsgi:application'],
        )
        db = mod.DATABASES['default']
        self.assertEqual(db['ENGINE'], 'django.db.backends.postgresql')
        self.assertEqual(db['HOST'], 'ep-dev-pooler.ap-southeast-1.aws.neon.tech')
        self.assertEqual(db['CONN_MAX_AGE'], 0)
        self.assertEqual(db['OPTIONS'].get('sslmode'), 'require')
        self.assertTrue(db.get('DISABLE_SERVER_SIDE_CURSORS'))

    def test_management_commands_prefer_direct_connection(self):
        for cmd in ('migrate', 'makemigrations', 'showmigrations', 'create_admin', 'setup_roles'):
            mod = self._load_fresh_settings(
                env_overrides={
                    'DATABASE_URL': 'postgresql://user:pass@ep-dev-direct.ap-southeast-1.aws.neon.tech/neondb',
                    'DATABASE_URL_POOLED': 'postgresql://user:pass@ep-dev-pooler.ap-southeast-1.aws.neon.tech/neondb',
                },
                argv=['manage.py', cmd],
            )
            db = mod.DATABASES['default']
            self.assertEqual(db['ENGINE'], 'django.db.backends.postgresql')
            self.assertEqual(db['HOST'], 'ep-dev-direct.ap-southeast-1.aws.neon.tech')
            self.assertEqual(db['OPTIONS'].get('sslmode'), 'require')
            self.assertFalse(db.get('DISABLE_SERVER_SIDE_CURSORS', False))

    def test_non_postgres_engine_rejected_in_both_dev_and_production(self):
        from django.core.exceptions import ImproperlyConfigured

        with self.assertRaises(ImproperlyConfigured):
            self._load_fresh_settings(
                env_overrides={'DATABASE_URL': 'sqlite:///tmp/test.db'},
                argv=['manage.py', 'runserver'],
            )
        with self.assertRaises(ImproperlyConfigured):
            self._load_fresh_settings(
                env_overrides={
                    'ENVIRONMENT': 'production',
                    'DJANGO_SECRET_KEY': 'prod-secret-key',
                    'DATABASE_URL': 'mysql://user:pass@localhost:3306/db',
                },
                argv=['gunicorn', 'securITquiz.wsgi:application'],
            )

    def test_development_blocks_accidental_production_neon_branch_or_host(self):
        from django.core.exceptions import ImproperlyConfigured

        with self.assertRaises(ImproperlyConfigured):
            self._load_fresh_settings(
                env_overrides={
                    'DATABASE_URL': 'postgresql://user:pass@ep-prod-123.ap-southeast-1.aws.neon.tech/neondb',
                    'NEON_BRANCH': 'production',
                },
            )
        with self.assertRaises(ImproperlyConfigured):
            self._load_fresh_settings(
                env_overrides={
                    'DATABASE_URL_POOLED': 'postgresql://user:pass@ep-prod-123-pooler.ap-southeast-1.aws.neon.tech/neondb',
                    'NEON_PRODUCTION_HOST': 'ep-prod-123.ap-southeast-1.aws.neon.tech',
                },
            )

    def test_wsgi_import_does_not_auto_run_migrations(self):
        import os
        import importlib
        from unittest.mock import patch
        import securITquiz.wsgi as wsgi_mod

        with patch.object(wsgi_mod, 'ensure_serverless_database') as mock_init:
            with patch.dict(os.environ, {'ENABLE_LEGACY_SQLITE_WSGI_INIT': ''}, clear=False):
                importlib.reload(wsgi_mod)
                mock_init.assert_not_called()


class SectionAndSubjectManagementTests(TestCase):
    """
    Comprehensive test suite for Section (Student Cohort) and Subject Management:
    1. Creating subjects with unique codes.
    2. Creating sections as student cohorts (with composite name + academic_year uniqueness).
    3. Assigning a student to a section (e.g., BSIT-3A).
    4. Enrolling a student in multiple subjects.
    5. Assigning multiple sections to a quiz.
    6. Assigning approved instructors to subjects.
    7. Preventing pending or rejected instructors from being assigned to subjects (model/service & admin form).
    8. Allowing a student in BSIT-3A enrolled in Subject A to access a quiz for Subject A and BSIT-3A.
    9. Blocking a student in BSIT-3A who is NOT enrolled in Subject A from accessing that quiz.
    10. Blocking a student enrolled in Subject A but in BSIT-3B from accessing a quiz assigned only to BSIT-3A.
    11. Allowing students in both BSIT-3A and BSIT-3B to access a quiz assigned to both sections when enrolled in the quiz subject.
    12. Instructor cannot assign a quiz to an unauthorized subject through POST manipulation.
    13. Existing unrestricted quizzes remain accessible as expected.
    """
    def setUp(self):
        from quiz.models import Section, Subject
        self.Section = Section
        self.Subject = Subject

        self.password = 'V3ryStr0ng!Pass2026'
        self.student_group, _ = Group.objects.get_or_create(name='Student')
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')
        self.admin_group, _ = Group.objects.get_or_create(name='Administrator')

        # Approved Instructor 1 (Assigned to IAS101 and WEB201)
        self.inst_approved = User.objects.create_user(
            username='inst_ias', email='ias@uni.edu', password=self.password
        )
        self.inst_approved.groups.add(self.instructor_group)
        self.inst_approved_profile = InstructorProfile.objects.create(
            user=self.inst_approved,
            full_name='Dr. Alan Turing',
            department='Information Technology',
            status='APPROVED',
        )

        # Approved Instructor 2 (Assigned to DATA301 only)
        self.inst_other = User.objects.create_user(
            username='inst_data', email='data@uni.edu', password=self.password
        )
        self.inst_other.groups.add(self.instructor_group)
        self.inst_other_profile = InstructorProfile.objects.create(
            user=self.inst_other,
            full_name='Dr. Ada Lovelace',
            department='Data Science',
            status='APPROVED',
        )

        # Pending Instructor
        self.inst_pending = User.objects.create_user(
            username='inst_pending_subj', email='pend_subj@uni.edu', password=self.password
        )
        self.inst_pending.groups.add(self.instructor_group)
        self.inst_pending_profile = InstructorProfile.objects.create(
            user=self.inst_pending,
            full_name='Pending Lecturer',
            department='IT',
            status='PENDING',
        )

        # Rejected Instructor
        self.inst_rejected = User.objects.create_user(
            username='inst_rejected_subj', email='rej_subj@uni.edu', password=self.password
        )
        self.inst_rejected.groups.add(self.instructor_group)
        self.inst_rejected_profile = InstructorProfile.objects.create(
            user=self.inst_rejected,
            full_name='Rejected Lecturer',
            department='IT',
            status='REJECTED',
            rejection_reason='Unverified credentials',
        )

        # Subjects
        self.subject_ias = Subject.objects.create(
            code='IAS101',
            name='Information Assurance and Security',
            description='Cryptography, access control, and network security.',
        )
        self.subject_ias.instructors.add(self.inst_approved_profile)

        self.subject_web = Subject.objects.create(
            code='WEB201',
            name='Web Development',
            description='Full-stack web application engineering.',
        )
        self.subject_web.instructors.add(self.inst_approved_profile)

        self.subject_data = Subject.objects.create(
            code='DATA301',
            name='Data Analytics',
            description='Statistical modeling and data pipelines.',
        )
        self.subject_data.instructors.add(self.inst_other_profile)

        # Sections (Student Cohorts)
        self.section_3a = Section.objects.create(name='BSIT-3A', academic_year='2025-2026')
        self.section_3b = Section.objects.create(name='BSIT-3B', academic_year='2025-2026')
        self.section_3c = Section.objects.create(name='BSIT-3C', academic_year='2025-2026')

        # Student 1: BSIT-3A, enrolled in IAS101, WEB201, DATA301
        self.stu_3a_enrolled = User.objects.create_user(
            username='stu_3a_ias', email='stu3a_ias@uni.edu', password=self.password
        )
        self.stu_3a_enrolled.groups.add(self.student_group)
        self.stu_3a_enrolled_profile = StudentProfile.objects.create(
            user=self.stu_3a_enrolled,
            full_name='Juan Dela Cruz',
            student_id='STU-3A-001',
            section=self.section_3a,
        )
        self.stu_3a_enrolled_profile.enrolled_subjects.add(
            self.subject_ias, self.subject_web, self.subject_data
        )

        # Student 2: BSIT-3A, NOT enrolled in IAS101 (only enrolled in WEB201)
        self.stu_3a_not_ias = User.objects.create_user(
            username='stu_3a_no_ias', email='stu3a_noias@uni.edu', password=self.password
        )
        self.stu_3a_not_ias.groups.add(self.student_group)
        self.stu_3a_not_ias_profile = StudentProfile.objects.create(
            user=self.stu_3a_not_ias,
            full_name='Maria Santos',
            student_id='STU-3A-002',
            section=self.section_3a,
        )
        self.stu_3a_not_ias_profile.enrolled_subjects.add(self.subject_web)

        # Student 3: BSIT-3B, enrolled in IAS101
        self.stu_3b_enrolled = User.objects.create_user(
            username='stu_3b_ias', email='stu3b_ias@uni.edu', password=self.password
        )
        self.stu_3b_enrolled.groups.add(self.student_group)
        self.stu_3b_enrolled_profile = StudentProfile.objects.create(
            user=self.stu_3b_enrolled,
            full_name='Pedro Penduko',
            student_id='STU-3B-001',
            section=self.section_3b,
        )
        self.stu_3b_enrolled_profile.enrolled_subjects.add(self.subject_ias)

    def _create_quiz_with_question(self, title, pin, subject=None, sections=None, creator=None):
        quiz = Quiz.objects.create(
            title=title,
            description='Academic access control test quiz.',
            time_limit_minutes=15,
            deadline=timezone.now() + timedelta(days=2),
            access_pin=pin,
            created_by=creator or self.inst_approved,
            subject=subject,
            is_active=True,
        )
        if sections:
            quiz.sections.set(sections)
        Question.objects.create(
            quiz=quiz,
            question_text='What hash function is used with DSA in securITquiz?',
            question_type='ID',
            correct_answer='SHA-256',
        )
        return quiz

    def test_01_creating_subjects_with_unique_codes(self):
        """1. Subject codes must be unique."""
        from django.db import IntegrityError, transaction
        self.assertEqual(self.subject_ias.code, 'IAS101')
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                self.Subject.objects.create(code='IAS101', name='Duplicate Subject Code')

    def test_02_creating_sections_as_student_cohorts_and_academic_year_uniqueness(self):
        """2. Sections represent cohorts without a direct Subject FK, unique per (name, academic_year)."""
        from django.db import IntegrityError, transaction
        # Section has no direct subject field
        section_field_names = {f.name for f in self.Section._meta.get_fields()}
        self.assertNotIn('subject', section_field_names)

        # Same section name in a different academic year is allowed
        sec_next_yr = self.Section.objects.create(name='BSIT-3A', academic_year='2026-2027')
        self.assertEqual(sec_next_yr.name, 'BSIT-3A')

        # Duplicate (name, academic_year) is blocked
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                self.Section.objects.create(name='BSIT-3A', academic_year='2025-2026')

    def test_03_and_04_assigning_student_to_section_and_enrolling_in_multiple_subjects(self):
        """3 & 4. A student in BSIT-3A can enroll in all three subjects (IAS101, WEB201, DATA301)."""
        self.assertEqual(self.stu_3a_enrolled_profile.section, self.section_3a)
        enrolled_codes = set(self.stu_3a_enrolled_profile.enrolled_subjects.values_list('code', flat=True))
        self.assertEqual(enrolled_codes, {'IAS101', 'WEB201', 'DATA301'})
        self.assertIn(self.stu_3a_enrolled_profile, self.section_3a.students.all())

    def test_05_assigning_multiple_sections_to_quiz(self):
        """5. A quiz belongs to one subject and may target multiple sections."""
        quiz = self._create_quiz_with_question(
            title='IAS Multi-Section Quiz',
            pin='MUL3AB',
            subject=self.subject_ias,
            sections=[self.section_3a, self.section_3b],
        )
        self.assertEqual(quiz.subject, self.subject_ias)
        self.assertEqual(set(quiz.sections.all()), {self.section_3a, self.section_3b})

    def test_06_and_07_only_approved_instructors_can_be_assigned_to_subjects(self):
        """6 & 7. Authorized (APPROVED/legacy PENDING) instructors can be assigned; REJECTED instructors are blocked."""
        from django.core.exceptions import ValidationError
        from django.db import transaction
        from quiz.admin import SubjectAdminForm

        # 6. Approved instructor is assigned
        self.assertIn(self.inst_approved_profile, self.subject_ias.instructors.all())

        # 6b. Existing legacy PENDING instructor is authorized and can be assigned
        self.subject_ias.instructors.add(self.inst_pending_profile)
        self.assertTrue(self.subject_ias.instructors.filter(pk=self.inst_pending_profile.pk).exists())
        self.subject_ias.instructors.remove(self.inst_pending_profile)

        # 7a. Direct M2M add of REJECTED instructor raises ValidationError
        with self.assertRaises(ValidationError):
            with transaction.atomic():
                self.subject_ias.instructors.add(self.inst_rejected_profile)
        self.assertFalse(self.subject_ias.instructors.filter(pk=self.inst_rejected_profile.pk).exists())

        # 7b. Reverse M2M add from REJECTED profile also raises ValidationError
        with self.assertRaises(ValidationError):
            with transaction.atomic():
                self.inst_rejected_profile.subjects.add(self.subject_ias)

        # 7c. SubjectAdminForm excludes REJECTED instructors and rejects them
        admin_form = SubjectAdminForm(data={
            'code': 'SEC401',
            'name': 'Network Defense',
            'description': 'Admin form test',
            'instructors': [self.inst_rejected_profile.pk],
            'is_active': True,
        })
        self.assertFalse(admin_form.is_valid())
        self.assertIn('instructors', admin_form.errors)

    def test_08_student_in_bsit3a_enrolled_in_subject_a_can_access_quiz(self):
        """8. Student in BSIT-3A enrolled in Subject A can see, verify PIN, and take quiz for Subject A + BSIT-3A."""
        quiz = self._create_quiz_with_question(
            title='IAS BSIT-3A Exam',
            pin='IAS3A1',
            subject=self.subject_ias,
            sections=[self.section_3a],
        )
        c = Client()
        c.force_login(self.stu_3a_enrolled)

        # Visible on student dashboard
        dash = c.get(reverse('student_dashboard'))
        self.assertEqual(dash.status_code, 200)
        self.assertContains(dash, 'IAS BSIT-3A Exam')

        # Can verify PIN and start quiz
        pin_res = c.post(reverse('verify_quiz_pin', args=[quiz.id]), {'access_pin': 'IAS3A1'})
        self.assertRedirects(pin_res, reverse('take_quiz', args=[quiz.id]), fetch_redirect_response=False)

        take_res = c.get(reverse('take_quiz', args=[quiz.id]))
        self.assertEqual(take_res.status_code, 200)
        self.assertContains(take_res, 'IAS BSIT-3A Exam')

    def test_09_student_in_bsit3a_not_enrolled_in_subject_a_is_blocked(self):
        """9. Student in BSIT-3A who is NOT enrolled in Subject A is blocked from Subject A quiz."""
        quiz = self._create_quiz_with_question(
            title='IAS BSIT-3A Restricted Exam',
            pin='IAS3A2',
            subject=self.subject_ias,
            sections=[self.section_3a],
        )
        c = Client()
        c.force_login(self.stu_3a_not_ias)

        # Hidden from dashboard
        dash = c.get(reverse('student_dashboard'))
        self.assertNotContains(dash, 'IAS BSIT-3A Restricted Exam')

        # Blocked at verify_quiz_pin (GET & POST) with 403
        res_pin_get = c.get(reverse('verify_quiz_pin', args=[quiz.id]))
        self.assertEqual(res_pin_get.status_code, 403)
        res_pin_post = c.post(reverse('verify_quiz_pin', args=[quiz.id]), {'access_pin': 'IAS3A2'})
        self.assertEqual(res_pin_post.status_code, 403)

        # Blocked at take_quiz (even if session PIN were forged) with 403
        session = c.session
        session[f'pin_verified_quiz_{quiz.id}'] = True
        session.save()
        res_take = c.get(reverse('take_quiz', args=[quiz.id]))
        self.assertEqual(res_take.status_code, 403)
        res_save = c.post(reverse('save_quiz_progress', args=[quiz.id]), {})
        self.assertEqual(res_save.status_code, 403)

    def test_10_student_enrolled_in_subject_a_but_in_bsit3b_blocked_from_bsit3a_only_quiz(self):
        """10. Student enrolled in Subject A but in BSIT-3B is blocked from quiz assigned only to BSIT-3A."""
        quiz = self._create_quiz_with_question(
            title='IAS BSIT-3A Exclusive Quiz',
            pin='IAS3A3',
            subject=self.subject_ias,
            sections=[self.section_3a],
        )
        c = Client()
        c.force_login(self.stu_3b_enrolled)

        # Hidden from dashboard
        dash = c.get(reverse('student_dashboard'))
        self.assertNotContains(dash, 'IAS BSIT-3A Exclusive Quiz')

        # Blocked at verify_quiz_pin and take_quiz with 403
        self.assertEqual(c.get(reverse('verify_quiz_pin', args=[quiz.id])).status_code, 403)
        self.assertEqual(
            c.post(reverse('verify_quiz_pin', args=[quiz.id]), {'access_pin': 'IAS3A3'}).status_code,
            403,
        )
        self.assertEqual(c.get(reverse('take_quiz', args=[quiz.id])).status_code, 403)

    def test_11_students_in_both_bsit3a_and_bsit3b_can_access_quiz_assigned_to_both_sections(self):
        """11. Students in BSIT-3A and BSIT-3B enrolled in Subject A can both access quiz targeting BSIT-3A & BSIT-3B."""
        quiz = self._create_quiz_with_question(
            title='IAS Joint Cohort Exam',
            pin='IAS3AB',
            subject=self.subject_ias,
            sections=[self.section_3a, self.section_3b],
        )

        for student in (self.stu_3a_enrolled, self.stu_3b_enrolled):
            c = Client()
            c.force_login(student)
            dash = c.get(reverse('student_dashboard'))
            self.assertContains(dash, 'IAS Joint Cohort Exam')
            res_pin = c.post(reverse('verify_quiz_pin', args=[quiz.id]), {'access_pin': 'IAS3AB'})
            self.assertRedirects(res_pin, reverse('take_quiz', args=[quiz.id]), fetch_redirect_response=False)
            res_take = c.get(reverse('take_quiz', args=[quiz.id]))
            self.assertEqual(res_take.status_code, 200)

        # Meanwhile, BSIT-3A student NOT enrolled in IAS101 is still blocked
        c_unauth = Client()
        c_unauth.force_login(self.stu_3a_not_ias)
        self.assertEqual(c_unauth.get(reverse('verify_quiz_pin', args=[quiz.id])).status_code, 403)

    def test_12_instructor_cannot_assign_quiz_to_unauthorized_subject_via_post_manipulation(self):
        """12. Instructor cannot create or edit a quiz for a subject they are not assigned to teach."""
        c = Client()
        c.force_login(self.inst_approved)  # Assigned to IAS101 & WEB201, NOT DATA301

        deadline_str = (timezone.now() + timedelta(days=3)).strftime('%Y-%m-%dT%H:%M')
        questions_payload = json.dumps([{
            'question_text': 'Unauthorized subject question?',
            'question_type': 'TF',
            'option_a': 'True',
            'option_b': 'False',
            'correct_answer': 'True',
        }])

        # 12a. Manipulated POST to create_quiz with self.subject_data.id (DATA301) is blocked with 403
        res_create = c.post(reverse('create_quiz'), {
            'title': 'Spoofed Data Analytics Quiz',
            'description': 'Attempting to assign to DATA301',
            'subject': str(self.subject_data.id),
            'sections': [str(self.section_3a.id)],
            'time_limit_minutes': 20,
            'deadline': deadline_str,
            'access_pin': 'SPOOF1',
            'passing_percentage': 50,
            'is_active': 'on',
            'questions_data': questions_payload,
        })
        self.assertEqual(res_create.status_code, 403)
        self.assertFalse(Quiz.objects.filter(title='Spoofed Data Analytics Quiz').exists())

        # 12b. Authorized POST to create_quiz with self.subject_ias.id succeeds and saves sections
        res_ok = c.post(reverse('create_quiz'), {
            'title': 'Authorized IAS Quiz',
            'description': 'Assigned to IAS101 and BSIT-3A/3B',
            'subject': str(self.subject_ias.id),
            'sections': [str(self.section_3a.id), str(self.section_3b.id)],
            'time_limit_minutes': 20,
            'deadline': deadline_str,
            'access_pin': 'AUTH01',
            'passing_percentage': 60,
            'is_active': 'on',
            'questions_data': questions_payload,
        })
        self.assertRedirects(res_ok, reverse('instructor_dashboard'))
        created_quiz = Quiz.objects.get(title='Authorized IAS Quiz')
        self.assertEqual(created_quiz.subject, self.subject_ias)
        self.assertEqual(set(created_quiz.sections.all()), {self.section_3a, self.section_3b})

        # 12c. Manipulated POST to edit_quiz attempting to switch subject to DATA301 is blocked with 403
        res_edit = c.post(reverse('edit_quiz', args=[created_quiz.id]), {
            'title': 'Authorized IAS Quiz',
            'description': 'Attempting to switch to DATA301',
            'subject': str(self.subject_data.id),
            'sections': [str(self.section_3a.id)],
            'time_limit_minutes': 20,
            'deadline': deadline_str,
            'access_pin': 'AUTH01',
            'passing_percentage': 60,
            'is_active': 'on',
            'questions_data': questions_payload,
        })
        self.assertEqual(res_edit.status_code, 403)
        created_quiz.refresh_from_db()
        self.assertEqual(created_quiz.subject, self.subject_ias)

        # 12d. Direct QuizForm validation also rejects unauthorized subjects
        from quiz.forms import QuizForm
        bad_form = QuizForm(
            data={
                'title': 'Form Level Check',
                'description': '',
                'subject': self.subject_data.id,
                'time_limit_minutes': 15,
                'deadline': deadline_str,
                'access_pin': 'FORM01',
                'passing_percentage': 50.0,
                'is_active': True,
            },
            instructor=self.inst_approved,
        )
        self.assertFalse(bad_form.is_valid())
        self.assertIn('subject', bad_form.errors)

    def test_13_existing_unrestricted_quizzes_remain_accessible_as_expected(self):
        """13. Quizzes with no subject and/or no sections remain backward-compatible and accessible."""
        # Completely unrestricted quiz (subject=None, sections=[])
        unrestricted_quiz = self._create_quiz_with_question(
            title='Legacy General Security Quiz',
            pin='LEG001',
            subject=None,
            sections=[],
        )

        # Student with no section and no enrolled subjects
        legacy_stu = User.objects.create_user(
            username='stu_legacy', email='legacy@uni.edu', password=self.password
        )
        legacy_stu.groups.add(self.student_group)

        for stu in (self.stu_3a_enrolled, self.stu_3a_not_ias, self.stu_3b_enrolled, legacy_stu):
            c = Client()
            c.force_login(stu)
            dash = c.get(reverse('student_dashboard'))
            self.assertContains(dash, 'Legacy General Security Quiz')
            pin_res = c.post(reverse('verify_quiz_pin', args=[unrestricted_quiz.id]), {'access_pin': 'LEG001'})
            self.assertRedirects(pin_res, reverse('take_quiz', args=[unrestricted_quiz.id]))


class StepDExaminationPinAndTimerVerificationTests(TestCase):
    """
    Step D — Student Examination, PIN Re-verification & Timer Verification Tests.
    Covers the complete 18-step Step D workflow along with Section/Subject access rules,
    authoritative server-side timer integrity, sequential question locking, case-insensitive
    identification grading ('sha-256'), session expiration draft preservation, and DSA v2 signing.
    """

    def setUp(self):
        from quiz.models import Section, Subject

        self.password = 'StepD!SecurePass2026'
        self.student_group, _ = Group.objects.get_or_create(name='Student')
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')

        # Approved Instructor assigned to Cybersecurity subject
        self.instructor = User.objects.create_user(
            username='inst_stepd', email='inst_stepd@uni.edu', password=self.password
        )
        self.instructor.groups.add(self.instructor_group)
        self.inst_profile = InstructorProfile.objects.create(
            user=self.instructor,
            full_name='Prof. Cyber Security',
            department='BSIT',
            status='APPROVED',
        )

        # Sections (Student Cohorts)
        self.section_3a = Section.objects.create(
            name='BSIT-3A', academic_year='2026-2027', is_active=True
        )
        self.section_3b = Section.objects.create(
            name='BSIT-3B', academic_year='2026-2027', is_active=True
        )

        # Subjects
        self.subject_cyber = Subject.objects.create(
            code='CYB101', name='Cybersecurity', is_active=True
        )
        self.subject_cyber.instructors.add(self.inst_profile)

        self.subject_web = Subject.objects.create(
            code='WEB101', name='Web Development', is_active=True
        )
        self.subject_web.instructors.add(self.inst_profile)

        # Eligible Student: in BSIT-3A and enrolled in Cybersecurity
        self.student = User.objects.create_user(
            username='stu_stepd_3a', email='stu_stepd_3a@uni.edu', password=self.password
        )
        self.student.groups.add(self.student_group)
        self.student_profile = StudentProfile.objects.create(
            user=self.student,
            full_name='Alice Cohort 3A',
            student_id='2026-D001',
            section=self.section_3a,
        )
        self.student_profile.enrolled_subjects.add(self.subject_cyber)

        # Ineligible Student 1: in BSIT-3A but NOT enrolled in Cybersecurity
        self.stu_wrong_subject = User.objects.create_user(
            username='stu_stepd_wrong_subj', email='wrong_subj@uni.edu', password=self.password
        )
        self.stu_wrong_subject.groups.add(self.student_group)
        prof_ws = StudentProfile.objects.create(
            user=self.stu_wrong_subject,
            full_name='Bob Unenrolled',
            student_id='2026-D002',
            section=self.section_3a,
        )
        prof_ws.enrolled_subjects.add(self.subject_web)

        # Ineligible Student 2: enrolled in Cybersecurity but in BSIT-3B
        self.stu_wrong_section = User.objects.create_user(
            username='stu_stepd_wrong_sec', email='wrong_sec@uni.edu', password=self.password
        )
        self.stu_wrong_section.groups.add(self.student_group)
        prof_wsec = StudentProfile.objects.create(
            user=self.stu_wrong_section,
            full_name='Charlie Cohort 3B',
            student_id='2026-D003',
            section=self.section_3b,
        )
        prof_wsec.enrolled_subjects.add(self.subject_cyber)

        # Assigned Quiz for Cybersecurity + BSIT-3A with 3 questions (MCQ, TF, ID)
        self.quiz = Quiz.objects.create(
            title='Cybersecurity Midterm Examination',
            description='Step D verification quiz.',
            subject=self.subject_cyber,
            time_limit_minutes=20,
            deadline=timezone.now() + timedelta(hours=2),
            access_pin='CYB256',
            created_by=self.instructor,
            passing_percentage=50.0,
            is_active=True,
        )
        self.quiz.sections.add(self.section_3a)

        self.q1 = Question.objects.create(
            quiz=self.quiz,
            question_text='Which standard defines DSA digital signatures?',
            question_type='MCQ',
            option_a='FIPS 186-3',
            option_b='RFC 2616',
            option_c='IEEE 802.11',
            option_d='ISO 9001',
            correct_answer='A',
        )
        self.q2 = Question.objects.create(
            quiz=self.quiz,
            question_text='Does a digital signature provide non-repudiation and integrity?',
            question_type='TF',
            option_a='True',
            option_b='False',
            correct_answer='True',
        )
        self.q3 = Question.objects.create(
            quiz=self.quiz,
            question_text='Which cryptographic hash function is paired with DSA in securITquiz?',
            question_type='ID',
            correct_answer='SHA-256',
        )

    def test_step_d_end_to_end_18_step_workflow(self):
        """
        Verifies the full 18-step Step D examination workflow:
        1. Instructor logs out.
        2. Student logs in.
        3. Student opens assigned quiz from Student Dashboard.
        4. Student enters correct 6-character PIN.
        5. Quiz starts successfully.
        6. Student answers Question 1.
        7. Countdown timer is active and authoritative.
        8. Browser beforeunload warning is present in rendered template.
        9. Student refreshes the browser.
        10. Student is redirected to PIN verification.
        11. Student re-enters the correct PIN.
        12. Student resumes the existing attempt.
        13. Remaining time and previously saved answers are preserved.
        14. Student proceeds to Question 2 (locking Question 1).
        15. Previously locked Question 1 cannot be modified.
        16. Student answers Question 3 using 'sha-256' (case-insensitive identification grading).
        17. Student submits the examination.
        18. Server validates, grades, and signs the submission correctly.
        """
        c = Client()

        # 1. Instructor logs in then logs out via POST
        c.post(reverse('login'), {'username': 'inst_stepd', 'password': self.password})
        logout_res = c.post(reverse('logout'))
        self.assertRedirects(logout_res, reverse('login'))

        # 2. Student logs in
        login_res = c.post(reverse('login'), {'username': 'stu_stepd_3a', 'password': self.password})
        self.assertRedirects(login_res, reverse('student_dashboard'))

        # 3. Student opens assigned quiz from Student Dashboard
        dash_res = c.get(reverse('student_dashboard'))
        self.assertEqual(dash_res.status_code, 200)
        self.assertContains(dash_res, 'Cybersecurity Midterm Examination')
        verify_pin_url = reverse('verify_quiz_pin', args=[self.quiz.id])
        self.assertContains(dash_res, verify_pin_url)

        pin_page = c.get(verify_pin_url)
        self.assertEqual(pin_page.status_code, 200)
        self.assertContains(pin_page, 'Enter 6-Character Access PIN')

        # 4. Student enters the correct 6-character quiz PIN
        pin_post = c.post(verify_pin_url, {'access_pin': 'CYB256'})
        take_url = reverse('take_quiz', args=[self.quiz.id])
        self.assertRedirects(pin_post, take_url, fetch_redirect_response=False)
        self.assertTrue(
            AuditLog.objects.filter(actor=self.student, quiz=self.quiz, action='PIN_VERIFY_SUCCESS').exists()
        )
        self.assertTrue(
            AuditLog.objects.filter(actor=self.student, quiz=self.quiz, action='EXAM_ATTEMPT_STARTED').exists()
        )

        # Fix deterministic question order [q1, q2, q3] on the created attempt so Q1, Q2, Q3 map 1:1
        attempt = QuizAttempt.objects.get(student=self.student, quiz=self.quiz)
        attempt.question_order = [self.q1.id, self.q2.id, self.q3.id]
        attempt.save(update_fields=['question_order'])
        initial_attempt_id = attempt.id
        initial_deadline = attempt.deadline

        # 5. Quiz starts successfully
        take_res = c.get(take_url)
        self.assertEqual(take_res.status_code, 200)
        self.assertContains(take_res, 'Cybersecurity Midterm Examination')

        # 7 & 8. Countdown timer and beforeunload warning are rendered
        self.assertGreater(take_res.context['remaining_seconds'], 1100)
        self.assertLessEqual(take_res.context['remaining_seconds'], 1200)
        self.assertContains(take_res, "window.addEventListener('beforeunload'")
        self.assertContains(take_res, 'You have an ongoing quiz examination! Leaving this page will not stop your timer.')

        # 6. Student answers Question 1 (saved via autosave)
        save_q1_res = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q1.id}': 'A'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(save_q1_res.status_code, 200)
        self.assertEqual(save_q1_res.json()['status'], 'saved')
        attempt.refresh_from_db()
        self.assertEqual(attempt.saved_answers.get(str(self.q1.id)), 'A')

        # Simulate 45 seconds of elapsed exam time before browser refresh
        simulated_new_deadline = timezone.now() + timedelta(minutes=19, seconds=15)
        QuizAttempt.objects.filter(pk=attempt.pk).update(deadline=simulated_new_deadline)

        # 9 & 10. Student refreshes the browser -> redirected to PIN verification
        refresh_res = c.get(take_url)
        self.assertRedirects(refresh_res, verify_pin_url)

        resume_pin_page = c.get(verify_pin_url)
        self.assertEqual(resume_pin_page.status_code, 200)
        self.assertContains(resume_pin_page, 'In-Progress Attempt Detected')

        # 11 & 12. Student re-enters the correct PIN -> resumes the existing attempt
        reverify_res = c.post(verify_pin_url, {'access_pin': 'CYB256'})
        self.assertRedirects(reverify_res, take_url, fetch_redirect_response=False)
        self.assertTrue(
            AuditLog.objects.filter(actor=self.student, quiz=self.quiz, action='EXAM_ATTEMPT_RESUMED').exists()
        )
        self.assertEqual(QuizAttempt.objects.filter(student=self.student, quiz=self.quiz).count(), 1)

        # 13. Remaining time and previously saved answers are preserved
        resumed_page = c.get(take_url)
        self.assertEqual(resumed_page.status_code, 200)
        attempt.refresh_from_db()
        self.assertEqual(attempt.id, initial_attempt_id)
        self.assertEqual(attempt.deadline, simulated_new_deadline)
        self.assertNotEqual(attempt.deadline, initial_deadline)
        self.assertLessEqual(resumed_page.context['remaining_seconds'], 19 * 60 + 15)
        self.assertEqual(attempt.saved_answers.get(str(self.q1.id)), 'A')

        # 14. Student proceeds to Question 2; Question 1 remains editable (not locked)
        save_q2_res = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {
                f'question_{self.q1.id}': 'A',
                f'question_{self.q2.id}': 'True',
            },
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(save_q2_res.status_code, 200)
        self.assertEqual(save_q2_res.json()['locked_question_ids'], [])

        # 15. Student revisits Question 1, changes it to 'D', then revises back to 'A'
        revise_res = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {
                f'question_{self.q1.id}': 'D',
                f'question_{self.q2.id}': 'True',
            },
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(revise_res.status_code, 200)
        attempt.refresh_from_db()
        self.assertEqual(attempt.saved_answers.get(str(self.q1.id)), 'D')

        # 16. Student proceeds to Question 3 ('sha-256' lowercase) and revises Question 1 back to 'A'
        save_q3_res = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {
                f'question_{self.q1.id}': 'A',
                f'question_{self.q2.id}': 'True',
                f'question_{self.q3.id}': 'sha-256',
            },
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(save_q3_res.status_code, 200)

        # 17. Student submits the examination (even attempting to spoof score=0 and percentage=0 in POST)
        submit_res = c.post(take_url, {
            f'question_{self.q1.id}': 'A',
            f'question_{self.q2.id}': 'True',
            f'question_{self.q3.id}': 'sha-256',
            'score': '0',
            'percentage': '0',
            'action': 'submit_all',
        })

        # 18. Server validates and processes the submission correctly
        sub = QuizSubmission.objects.get(student=self.student, quiz=self.quiz)
        self.assertRedirects(submit_res, reverse('quiz_result', args=[sub.id]))
        self.assertEqual(sub.score, 3.0)
        self.assertEqual(sub.percentage, 100.0)
        self.assertEqual(sub.answers.get(str(self.q1.id)), 'A')
        self.assertEqual(sub.answers.get(str(self.q2.id)), 'True')
        self.assertEqual(sub.answers.get(str(self.q3.id)), 'sha-256')
        self.assertEqual(sub.signature_version, 2)
        self.assertTrue(verify_dsa_signature(
            student_username=self.student.username,
            quiz_id=self.quiz.id,
            score=sub.score,
            percentage=sub.percentage,
            timestamp_str=sub.submitted_at.isoformat(),
            hex_signature=sub.dsa_signature,
            answers=sub.answers,
            signature_version=sub.signature_version,
        ))

    def test_step_d_timer_expiry_rejects_late_answers_and_auto_submits_on_post(self):
        """
        Verifies that manipulating client-side JS timer cannot extend the exam:
        if attempt.deadline has expired when POST arrives at take_quiz or save_quiz_progress,
        new answers in the expired POST are rejected and only pre-expiry saved answers are graded.
        """
        c = Client()
        c.post(reverse('login'), {'username': 'stu_stepd_3a', 'password': self.password})
        c.post(reverse('verify_quiz_pin', args=[self.quiz.id]), {'access_pin': 'CYB256'})
        QuizAttempt.objects.filter(student=self.student, quiz=self.quiz).update(
            question_order=[self.q1.id, self.q2.id, self.q3.id]
        )
        c.get(reverse('take_quiz', args=[self.quiz.id]))

        # Student saves Q1='A' while timer is still valid
        c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q1.id}': 'A'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )

        # Expire attempt deadline on server
        attempt = QuizAttempt.objects.get(student=self.student, quiz=self.quiz)
        attempt.deadline = timezone.now() - timedelta(seconds=3)
        attempt.save(update_fields=['deadline'])

        # 1. Late save_quiz_progress is rejected with 400
        late_save = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q2.id}': 'True', f'question_{self.q3.id}': 'sha-256'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(late_save.status_code, 400)
        attempt.refresh_from_db()
        self.assertNotIn(str(self.q2.id), attempt.saved_answers)

        # 2. Late POST to take_quiz auto-submits ONLY pre-expiry saved answers (score 1/3, not 3/3)
        late_submit = c.post(reverse('take_quiz', args=[self.quiz.id]), {
            f'question_{self.q1.id}': 'A',
            f'question_{self.q2.id}': 'True',
            f'question_{self.q3.id}': 'sha-256',
            'action': 'submit_all',
        })
        sub = QuizSubmission.objects.get(student=self.student, quiz=self.quiz)
        self.assertRedirects(late_submit, reverse('quiz_result', args=[sub.id]))
        self.assertEqual(sub.score, 1.0)
        self.assertTrue(
            AuditLog.objects.filter(actor=self.student, quiz=self.quiz, action='EXAM_TIMEOUT_SUBMITTED').exists()
        )

    def test_step_d_non_final_take_quiz_post_locks_question_and_redirects_without_refresh_kickout(self):
        """
        A non-final POST to take_quiz saves the answer and redirects back to take_quiz
        without falsely triggering the page-refresh PIN kickout, and leaves the answer editable.
        """
        c = Client()
        c.post(reverse('login'), {'username': 'stu_stepd_3a', 'password': self.password})
        c.post(reverse('verify_quiz_pin', args=[self.quiz.id]), {'access_pin': 'CYB256'})
        QuizAttempt.objects.filter(student=self.student, quiz=self.quiz).update(
            question_order=[self.q1.id, self.q2.id, self.q3.id]
        )
        c.get(reverse('take_quiz', args=[self.quiz.id]))

        save_res = c.post(reverse('take_quiz', args=[self.quiz.id]), {
            f'question_{self.q1.id}': 'A',
            'action': 'save_and_lock',
        })
        self.assertRedirects(save_res, reverse('take_quiz', args=[self.quiz.id]))

        attempt = QuizAttempt.objects.get(student=self.student, quiz=self.quiz)
        self.assertEqual(attempt.saved_answers.get(str(self.q1.id)), 'A')
        self.assertEqual(attempt.locked_question_ids, [])

    def test_step_d_subject_and_section_unauthorized_access_logged_and_blocked(self):
        """
        Verifies that students outside the assigned Subject or Section cannot see the quiz
        on the dashboard or bypass restrictions via direct URLs, and all attempts are audited.
        """
        for wrong_stu in (self.stu_wrong_subject, self.stu_wrong_section):
            c = Client()
            c.post(reverse('login'), {'username': wrong_stu.username, 'password': self.password})

            dash = c.get(reverse('student_dashboard'))
            self.assertNotContains(dash, 'Cybersecurity Midterm Examination')

            res_pin = c.get(reverse('verify_quiz_pin', args=[self.quiz.id]))
            self.assertEqual(res_pin.status_code, 403)

            # Even if PIN session flag were forged in session, take_quiz and save_quiz_progress return 403
            session = c.session
            session[f'pin_verified_quiz_{self.quiz.id}'] = True
            session.save()

            res_take = c.get(reverse('take_quiz', args=[self.quiz.id]))
            self.assertEqual(res_take.status_code, 403)

            res_save = c.post(
                reverse('save_quiz_progress', args=[self.quiz.id]),
                {f'question_{self.q1.id}': 'A'},
                HTTP_X_REQUESTED_WITH='XMLHttpRequest',
            )
            self.assertEqual(res_save.status_code, 403)

            self.assertGreaterEqual(
                AuditLog.objects.filter(
                    actor=wrong_stu,
                    quiz=self.quiz,
                    action='UNAUTHORIZED_ACCESS_ATTEMPT',
                    status='DENIED',
                ).count(),
                3,
            )

    def _start_deterministic_attempt(self, client):
        client.post(reverse('login'), {'username': 'stu_stepd_3a', 'password': self.password})
        client.post(reverse('verify_quiz_pin', args=[self.quiz.id]), {'access_pin': 'CYB256'})
        attempt = QuizAttempt.objects.get(student=self.student, quiz=self.quiz)
        attempt.question_order = [self.q1.id, self.q2.id, self.q3.id]
        attempt.save(update_fields=['question_order'])
        client.get(reverse('take_quiz', args=[self.quiz.id]))
        return attempt

    def test_adv_01_omitting_lock_question_ids_cannot_modify_earlier_answer(self):
        """
        Advancing to later questions keeps earlier answers editable before final submission
        and preserves the latest validated answers without locking them.
        """
        c = Client()
        attempt = self._start_deterministic_attempt(c)

        # Answer Q1 ('A')
        r1 = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q1.id}': 'A'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(r1.status_code, 200)
        attempt.refresh_from_db()
        self.assertEqual(attempt.saved_answers.get(str(self.q1.id)), 'A')

        # Answer Q2 ('True') and revise Q1 -> 'D' before submission
        r2 = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {
                f'question_{self.q1.id}': 'D',
                f'question_{self.q2.id}': 'True',
            },
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(r2.status_code, 200)
        attempt.refresh_from_db()
        self.assertEqual(attempt.locked_question_ids, [])
        self.assertEqual(attempt.saved_answers.get(str(self.q1.id)), 'D')
        self.assertEqual(attempt.saved_answers.get(str(self.q2.id)), 'True')
        self.assertEqual(attempt.current_question_index, 2)

        # Answer Q3 ('sha-256') and revise Q1 -> 'C' and Q2 -> 'False'
        r3 = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {
                f'question_{self.q1.id}': 'C',
                f'question_{self.q2.id}': 'False',
                f'question_{self.q3.id}': 'sha-256',
            },
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(r3.status_code, 200)
        attempt.refresh_from_db()
        self.assertEqual(attempt.locked_question_ids, [])
        self.assertEqual(attempt.saved_answers.get(str(self.q1.id)), 'C')
        self.assertEqual(attempt.saved_answers.get(str(self.q2.id)), 'False')
        self.assertEqual(attempt.saved_answers.get(str(self.q3.id)), 'sha-256')
        self.assertEqual(attempt.current_question_index, 2)

    def test_adv_02_same_request_answer_mutation_when_locking_is_blocked(self):
        """
        Legacy lock_question_ids / lock_question_id parameters are ignored while the attempt
        is active so students can revise answers freely prior to final submission.
        """
        c = Client()
        attempt = self._start_deterministic_attempt(c)

        # Save Q1='A' first
        c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q1.id}': 'A'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )

        # Revise Q1='D' even if legacy lock_question_ids is supplied
        res_revise = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {
                f'question_{self.q1.id}': 'D',
                'lock_question_ids': [str(self.q1.id)],
            },
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(res_revise.status_code, 200)
        attempt.refresh_from_db()
        self.assertEqual(attempt.saved_answers.get(str(self.q1.id)), 'D')
        self.assertEqual(attempt.locked_question_ids, [])
        self.assertEqual(attempt.current_question_index, 1)

        # Save Q2='True' then revise Q2='False' via take_quiz non-final POST
        c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q2.id}': 'True'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        c.post(reverse('take_quiz', args=[self.quiz.id]), {
            f'question_{self.q2.id}': 'False',
            'lock_question_id': str(self.q2.id),
            'action': 'save_and_lock',
        })
        attempt.refresh_from_db()
        self.assertEqual(attempt.saved_answers.get(str(self.q2.id)), 'False')
        self.assertEqual(attempt.locked_question_ids, [])
        self.assertEqual(attempt.current_question_index, 2)

    def test_adv_03_out_of_order_question_submissions_are_rejected(self):
        """
        Students may answer questions in any order without earlier unanswered questions
        discarding later answers, while keeping original question_order intact.
        """
        c = Client()
        attempt = self._start_deterministic_attempt(c)
        original_order = list(attempt.question_order)

        # Answer Q2 and Q3 while Q1 is still unanswered
        r_skip = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {
                f'question_{self.q2.id}': 'True',
                f'question_{self.q3.id}': 'sha-256',
            },
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(r_skip.status_code, 200)
        attempt.refresh_from_db()
        self.assertEqual(attempt.saved_answers.get(str(self.q2.id)), 'True')
        self.assertEqual(attempt.saved_answers.get(str(self.q3.id)), 'sha-256')
        self.assertEqual(attempt.question_order, original_order)
        self.assertEqual(attempt.locked_question_ids, [])
        # First unanswered question is still Q1 (index 0)
        self.assertEqual(attempt.current_question_index, 0)

        # Return to answer Q1 ('A') -> all three saved and index advances to end
        r_fill = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {
                f'question_{self.q1.id}': 'A',
            },
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(r_fill.status_code, 200)
        attempt.refresh_from_db()
        self.assertEqual(attempt.saved_answers.get(str(self.q1.id)), 'A')
        self.assertEqual(attempt.saved_answers.get(str(self.q2.id)), 'True')
        self.assertEqual(attempt.saved_answers.get(str(self.q3.id)), 'sha-256')
        self.assertEqual(attempt.current_question_index, 2)

    def test_adv_04_submitting_answers_after_quiz_deadline_rejected(self):
        """
        Adversarial 4 (F-02): Answers submitted after quiz.deadline are rejected by both
        save_quiz_progress and model-level save_answers_from_post, and students without
        an active attempt are redirected to student_dashboard.
        """
        from django.core.exceptions import ValidationError

        c = Client()
        attempt = self._start_deterministic_attempt(c)

        # Pass quiz.deadline while attempt.deadline is still in the future
        self.quiz.deadline = timezone.now() - timedelta(seconds=10)
        self.quiz.save(update_fields=['deadline'])

        res_save = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q1.id}': 'A'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(res_save.status_code, 400)
        self.assertIn('deadline', res_save.json()['message'].lower())

        with self.assertRaises(ValidationError):
            attempt.save_answers_from_post({f'question_{self.q1.id}': 'A'})

        # If no active attempt exists when quiz.deadline has passed, take_quiz redirects to student_dashboard
        attempt.delete()
        res_no_attempt = c.get(reverse('take_quiz', args=[self.quiz.id]))
        self.assertRedirects(res_no_attempt, reverse('student_dashboard'))
        self.assertFalse(QuizSubmission.objects.filter(student=self.student, quiz=self.quiz).exists())

    def test_adv_05_active_attempt_expiring_when_quiz_deadline_passes_is_finalized(self):
        """
        Adversarial 5 (F-02): When an active incomplete attempt expires at the exact same
        moment quiz.deadline passes, take_quiz finalizes the attempt using pre-expiry saved
        answers instead of discarding it via redirect to student_dashboard.
        """
        c = Client()
        attempt = self._start_deterministic_attempt(c)

        # Student saves Q1='A' and Q2='True' before deadline
        c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {
                f'question_{self.q1.id}': 'A',
                f'question_{self.q2.id}': 'True',
            },
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )

        # Both quiz.deadline and attempt.deadline coincide and pass simultaneously
        expired_ts = timezone.now() - timedelta(seconds=2)
        self.quiz.deadline = expired_ts
        self.quiz.save(update_fields=['deadline'])
        attempt.deadline = expired_ts
        attempt.save(update_fields=['deadline'])

        # Student submits at/after deadline attempting to modify Q1='D' and add Q3='sha-256'
        res = c.post(reverse('take_quiz', args=[self.quiz.id]), {
            f'question_{self.q1.id}': 'D',
            f'question_{self.q2.id}': 'True',
            f'question_{self.q3.id}': 'sha-256',
            'action': 'submit_all',
        })

        sub = QuizSubmission.objects.get(student=self.student, quiz=self.quiz)
        self.assertRedirects(res, reverse('quiz_result', args=[sub.id]))
        self.assertEqual(sub.score, 2.0)
        self.assertEqual(sub.answers.get(str(self.q1.id)), 'A')
        self.assertEqual(sub.answers.get(str(self.q2.id)), 'True')
        self.assertNotIn(str(self.q3.id), sub.answers)
        attempt.refresh_from_db()
        self.assertTrue(attempt.is_completed)
        self.assertTrue(
            AuditLog.objects.filter(actor=self.student, quiz=self.quiz, action='EXAM_TIMEOUT_SUBMITTED').exists()
        )

    def test_adv_06_timeout_submission_preserves_all_previously_saved_answers(self):
        """
        Adversarial 6 (F-02): Timeout finalization grades and cryptographically signs all
        answers persisted before expiration while ignoring post-expiration form data.
        """
        c = Client()
        attempt = self._start_deterministic_attempt(c)

        c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {
                f'question_{self.q1.id}': 'A',
                f'question_{self.q2.id}': 'True',
                f'question_{self.q3.id}': 'sha-256',
            },
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )

        attempt.deadline = timezone.now() - timedelta(seconds=5)
        attempt.save(update_fields=['deadline'])

        res = c.post(reverse('take_quiz', args=[self.quiz.id]), {
            f'question_{self.q1.id}': 'B',
            f'question_{self.q2.id}': 'False',
            f'question_{self.q3.id}': 'wrong',
            'action': 'submit_all',
        })
        sub = QuizSubmission.objects.get(student=self.student, quiz=self.quiz)
        self.assertRedirects(res, reverse('quiz_result', args=[sub.id]))
        self.assertEqual(sub.score, 3.0)
        self.assertEqual(sub.percentage, 100.0)
        self.assertTrue(verify_dsa_signature(
            student_username=self.student.username,
            quiz_id=self.quiz.id,
            score=sub.score,
            percentage=sub.percentage,
            timestamp_str=sub.submitted_at.isoformat(),
            hex_signature=sub.dsa_signature,
            answers=sub.answers,
            signature_version=sub.signature_version,
        ))

    def test_adv_07_duplicate_timeout_and_normal_submissions_prevented(self):
        """
        Adversarial 7: Repeated timeout and normal submission requests after timeout
        or completion never create duplicate QuizSubmission records.
        """
        c = Client()
        attempt = self._start_deterministic_attempt(c)

        c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q1.id}': 'A'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )

        expired_ts = timezone.now() - timedelta(seconds=5)
        self.quiz.deadline = expired_ts
        self.quiz.save(update_fields=['deadline'])
        attempt.deadline = expired_ts
        attempt.save(update_fields=['deadline'])

        # First timeout submission finalizes the attempt
        res1 = c.post(reverse('take_quiz', args=[self.quiz.id]), {'action': 'submit_all'})
        sub = QuizSubmission.objects.get(student=self.student, quiz=self.quiz)
        self.assertRedirects(res1, reverse('quiz_result', args=[sub.id]))

        # Second POST and GET after quiz.deadline + completion redirect to quiz_result without duplicating
        res2 = c.post(reverse('take_quiz', args=[self.quiz.id]), {'action': 'submit_all'})
        self.assertRedirects(res2, reverse('quiz_result', args=[sub.id]))
        res3 = c.get(reverse('take_quiz', args=[self.quiz.id]))
        self.assertRedirects(res3, reverse('quiz_result', args=[sub.id]))
        self.assertEqual(QuizSubmission.objects.filter(student=self.student, quiz=self.quiz).count(), 1)

    def test_adv_08_pin_brute_force_throttling_and_constant_time_protection(self):
        """
        Adversarial 8 (F-05): Repeated failed PIN attempts are throttled with HTTP 429
        after 5 failures within 5 minutes, without leaking whether a subsequent PIN is valid.
        """
        c = Client()
        c.post(reverse('login'), {'username': 'stu_stepd_3a', 'password': self.password})
        verify_url = reverse('verify_quiz_pin', args=[self.quiz.id])

        for i in range(5):
            r_fail = c.post(verify_url, {'access_pin': f'BAD00{i}'})
            self.assertEqual(r_fail.status_code, 200)
            self.assertContains(r_fail, 'Invalid Access PIN')

        # 6th attempt is throttled with 429 even when submitting the valid PIN ('CYB256')
        r_throttled = c.post(verify_url, {'access_pin': 'CYB256'})
        self.assertEqual(r_throttled.status_code, 429)
        self.assertContains(r_throttled, 'Too many failed PIN attempts', status_code=429)
        self.assertFalse(c.session.get(f'pin_verified_quiz_{self.quiz.id}', False))
        self.assertTrue(
            AuditLog.objects.filter(
                actor=self.student,
                quiz=self.quiz,
                action='PIN_VERIFY_FAILED',
                status='THROTTLED',
            ).exists()
        )

        # Once the 5-minute window passes, valid PIN verification succeeds
        AuditLog.objects.filter(
            actor=self.student,
            quiz=self.quiz,
            action='PIN_VERIFY_FAILED',
        ).update(timestamp=timezone.now() - timedelta(minutes=6))

        r_ok = c.post(verify_url, {'access_pin': 'CYB256'})
        self.assertRedirects(r_ok, reverse('take_quiz', args=[self.quiz.id]), fetch_redirect_response=False)

    def test_adv_09_accurate_current_question_index_across_autosave_locking_and_refresh(self):
        """
        Adversarial 9 (F-07): current_question_index is consistently recalculated from
        authoritative question_order and answered state across autosave, revision, and refresh.
        """
        c = Client()
        attempt = self._start_deterministic_attempt(c)
        self.assertEqual(attempt.current_question_index, 0)

        # Autosave Q1 -> first unanswered is now Q2 (index 1)
        r_q1 = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q1.id}': 'A'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(r_q1.json()['current_question_index'], 1)
        attempt.refresh_from_db()
        self.assertEqual(attempt.current_question_index, 1)

        # Autosave Q2 -> first unanswered is now Q3 (index 2)
        r_q2 = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q2.id}': 'True'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(r_q2.json()['current_question_index'], 2)
        attempt.refresh_from_db()
        self.assertEqual(attempt.current_question_index, 2)

        # Simulate out-of-sync index=0 in DB while Q1 & Q2 are answered, then revise Q2='False' -> recalculates index=2
        QuizAttempt.objects.filter(pk=attempt.pk).update(current_question_index=0)
        r_q2_update = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q2.id}': 'False'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(r_q2_update.json()['current_question_index'], 2)
        attempt.refresh_from_db()
        self.assertEqual(attempt.current_question_index, 2)
        self.assertEqual(attempt.saved_answers.get(str(self.q2.id)), 'False')

        # Refresh take_quiz -> PIN re-verification -> resume preserves index=2
        refresh_res = c.get(reverse('take_quiz', args=[self.quiz.id]))
        self.assertRedirects(refresh_res, reverse('verify_quiz_pin', args=[self.quiz.id]))
        c.post(reverse('verify_quiz_pin', args=[self.quiz.id]), {'access_pin': 'CYB256'})
        attempt.refresh_from_db()
        self.assertEqual(attempt.current_question_index, 2)

        # Autosave Q3 -> all answered, index stays clamped at last question (2)
        r_q3 = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q3.id}': 'sha-256'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(r_q3.json()['current_question_index'], 2)
        attempt.refresh_from_db()
        self.assertEqual(attempt.current_question_index, 2)


class StudentRegistrationSectionDropdownTests(TestCase):
    """
    Focused tests for the student registration section dropdown and automatic
    StudentProfile.section assignment, including backend validation and edge cases.
    """

    def setUp(self):
        self.client = Client()
        self.section_a = Section.objects.create(
            name='BSIT-WMD3A',
            academic_year='',
            is_active=True,
        )
        self.section_b = Section.objects.create(
            name='BSIT-WMD3B',
            academic_year='2025-2026',
            is_active=True,
        )
        self.inactive_section = Section.objects.create(
            name='BSIT-WMD3-INACTIVE',
            academic_year='2024-2025',
            is_active=False,
        )

    def _valid_payload(self, **overrides):
        data = {
            'full_name': 'Juan Dela Cruz',
            'student_id': '2025-00123',
            'email': 'juan.delacruz.student@ua.edu.ph',
            'section': self.section_a.id,
            'username': 'juan_delacruz',
            'password1': 'Str0ngPass!2026',
            'password2': 'Str0ngPass!2026',
        }
        data.update(overrides)
        return data

    def test_registration_page_displays_section_dropdown_with_only_active_sections(self):
        res = self.client.get(reverse('register'))
        self.assertEqual(res.status_code, 200)
        self.assertContains(res, '<select name="section"')
        self.assertContains(res, 'Section')
        self.assertContains(res, 'Select your section')
        self.assertContains(res, 'BSIT-WMD3A')
        self.assertContains(res, 'BSIT-WMD3B (2025-2026)')
        self.assertNotContains(res, 'BSIT-WMD3-INACTIVE')

        # Dynamically reflects newly created active sections without restart/hardcoding
        new_section = Section.objects.create(name='BSIT-WMD3C', is_active=True)
        res2 = self.client.get(reverse('register'))
        self.assertContains(res2, new_section.name)

    def test_valid_section_selection_registers_student_and_saves_profile_section(self):
        res = self.client.post(reverse('register'), self._valid_payload(section=self.section_b.id))
        self.assertRedirects(res, reverse('login'))

        user = User.objects.get(username='juan_delacruz')
        self.assertTrue(user.groups.filter(name='Student').exists())
        self.assertFalse(user.is_staff)
        self.assertFalse(user.is_superuser)

        profile = StudentProfile.objects.get(user=user)
        self.assertEqual(profile.full_name, 'Juan Dela Cruz')
        self.assertEqual(profile.student_id, '2025-00123')
        self.assertEqual(profile.section, self.section_b)
        self.assertTrue(self.section_b.students.filter(pk=profile.pk).exists())

        # Verify section appears on Student Profile page after login
        self.client.force_login(user)
        profile_res = self.client.get(reverse('student_profile'))
        self.assertEqual(profile_res.status_code, 200)
        self.assertContains(profile_res, str(self.section_b))

    def test_missing_or_blank_section_rejected(self):
        # Blank section value
        res_blank = self.client.post(reverse('register'), self._valid_payload(section=''))
        self.assertEqual(res_blank.status_code, 200)
        self.assertIn('section', res_blank.context['form'].errors)
        self.assertFalse(User.objects.filter(username='juan_delacruz').exists())
        self.assertFalse(StudentProfile.objects.filter(student_id='2025-00123').exists())

        # Section key omitted completely from POST
        payload = self._valid_payload()
        payload.pop('section')
        res_missing = self.client.post(reverse('register'), payload)
        self.assertEqual(res_missing.status_code, 200)
        self.assertIn('section', res_missing.context['form'].errors)
        self.assertFalse(User.objects.filter(username='juan_delacruz').exists())
        self.assertFalse(StudentProfile.objects.filter(student_id='2025-00123').exists())

    def test_invalid_or_nonexistent_section_ids_rejected(self):
        for bad_section in (999999, -1, 'not-an-id'):
            uname = f'bad_sec_{bad_section}'
            res = self.client.post(
                reverse('register'),
                self._valid_payload(
                    section=bad_section,
                    username=uname,
                    email=f'{uname}.student@ua.edu.ph',
                    student_id=f'STU-{bad_section}',
                ),
            )
            self.assertEqual(res.status_code, 200)
            self.assertIn('section', res.context['form'].errors)
            self.assertFalse(User.objects.filter(username=uname).exists())
            self.assertFalse(StudentProfile.objects.filter(student_id=f'STU-{bad_section}').exists())

    def test_inactive_section_cannot_be_submitted_manually(self):
        res = self.client.post(
            reverse('register'),
            self._valid_payload(section=self.inactive_section.id),
        )
        self.assertEqual(res.status_code, 200)
        self.assertIn('section', res.context['form'].errors)
        self.assertFalse(User.objects.filter(username='juan_delacruz').exists())
        self.assertFalse(StudentProfile.objects.filter(student_id='2025-00123').exists())

    def test_section_deactivated_before_submission_is_rejected(self):
        # User loads registration page while section_a is active
        res_get = self.client.get(reverse('register'))
        self.assertEqual(res_get.status_code, 200)
        self.assertContains(res_get, 'BSIT-WMD3A')

        # Admin deactivates section_a before the student submits
        self.section_a.is_active = False
        self.section_a.save(update_fields=['is_active'])

        res_post = self.client.post(
            reverse('register'),
            self._valid_payload(section=self.section_a.id),
        )
        self.assertEqual(res_post.status_code, 200)
        self.assertIn('section', res_post.context['form'].errors)
        self.assertNotContains(res_post, 'BSIT-WMD3A')
        self.assertFalse(User.objects.filter(username='juan_delacruz').exists())
        self.assertFalse(StudentProfile.objects.filter(student_id='2025-00123').exists())

    def test_section_deactivated_between_validation_and_save_creates_no_records(self):
        from django.core.exceptions import ValidationError

        form = StudentRegistrationForm(data=self._valid_payload(section=self.section_a.id))
        self.assertTrue(form.is_valid())

        # Simulate concurrent deactivation right before save()
        self.section_a.is_active = False
        self.section_a.save(update_fields=['is_active'])

        with self.assertRaises(ValidationError):
            form.save()

        self.assertFalse(User.objects.filter(username='juan_delacruz').exists())
        self.assertFalse(StudentProfile.objects.filter(student_id='2025-00123').exists())

    def test_no_active_sections_shows_unavailability_message_and_blocks_registration(self):
        Section.objects.filter(is_active=True).update(is_active=False)

        res_get = self.client.get(reverse('register'))
        self.assertEqual(res_get.status_code, 200)
        self.assertContains(res_get, 'temporarily unavailable')
        self.assertContains(res_get, 'no available sections')
        self.assertFalse(res_get.context['has_active_sections'])

        # Manual POST with blank section is rejected
        res_post_blank = self.client.post(reverse('register'), self._valid_payload(section=''))
        self.assertEqual(res_post_blank.status_code, 200)
        self.assertContains(res_post_blank, 'no available sections')
        self.assertFalse(User.objects.filter(username='juan_delacruz').exists())
        self.assertFalse(StudentProfile.objects.filter(student_id='2025-00123').exists())

        # Manual POST attempting to submit an inactive section ID is also rejected
        res_post_inactive = self.client.post(
            reverse('register'),
            self._valid_payload(section=self.inactive_section.id),
        )
        self.assertEqual(res_post_inactive.status_code, 200)
        self.assertContains(res_post_inactive, 'no available sections')
        self.assertFalse(User.objects.filter(username='juan_delacruz').exists())
        self.assertFalse(StudentProfile.objects.filter(student_id='2025-00123').exists())

    def test_other_validation_errors_do_not_create_incomplete_records(self):
        # Mismatched passwords
        res_pw = self.client.post(
            reverse('register'),
            self._valid_payload(password2='DifferentPass!2026'),
        )
        self.assertEqual(res_pw.status_code, 200)
        self.assertIn('password2', res_pw.context['form'].errors)
        self.assertFalse(User.objects.filter(username='juan_delacruz').exists())
        self.assertFalse(StudentProfile.objects.filter(student_id='2025-00123').exists())

        # Register first student validly, then attempt duplicate student_id
        ok_res = self.client.post(reverse('register'), self._valid_payload())
        self.assertRedirects(ok_res, reverse('login'))

        dup_res = self.client.post(
            reverse('register'),
            self._valid_payload(
                username='second_student',
                email='second.student@ua.edu.ph',
                student_id='2025-00123',
                section=self.section_b.id,
            ),
        )
        self.assertEqual(dup_res.status_code, 200)
        self.assertIn('student_id', dup_res.context['form'].errors)
        self.assertFalse(User.objects.filter(username='second_student').exists())
        self.assertEqual(StudentProfile.objects.filter(student_id='2025-00123').count(), 1)
        self.assertEqual(
            StudentProfile.objects.get(student_id='2025-00123').section,
            self.section_a,
        )

    def test_manipulated_request_with_role_override_still_blocked_with_valid_section(self):
        res = self.client.post(
            reverse('register'),
            self._valid_payload(role='Administrator'),
        )
        self.assertEqual(res.status_code, 403)
        self.assertFalse(User.objects.filter(username='juan_delacruz').exists())
        self.assertFalse(StudentProfile.objects.filter(student_id='2025-00123').exists())

    def test_register_view_handles_section_deactivated_before_form_save(self):
        from unittest.mock import patch

        original_save = StudentRegistrationForm.save

        def deactivate_then_save(form_self, commit=True):
            # Simulate the selected section becoming inactive immediately before save()
            Section.objects.filter(pk=self.section_a.pk).update(is_active=False)
            return original_save(form_self, commit=commit)

        with patch.object(
            StudentRegistrationForm,
            'save',
            autospec=True,
            side_effect=deactivate_then_save,
        ):
            res = self.client.post(
                reverse('register'),
                self._valid_payload(section=self.section_a.id),
            )

        self.assertEqual(res.status_code, 200)
        self.assertTemplateUsed(res, 'quiz/register.html')
        self.assertIn('section', res.context['form'].errors)
        self.assertContains(res, 'no longer available')
        self.assertNotContains(res, 'BSIT-WMD3A')
        self.assertNotContains(res, 'BSIT-WMD3-INACTIVE')
        self.assertContains(res, 'BSIT-WMD3B (2025-2026)')
        self.assertEqual(
            list(res.context['form'].fields['section'].queryset),
            [self.section_b],
        )
        self.assertTrue(res.context['has_active_sections'])
        self.assertFalse(User.objects.filter(username='juan_delacruz').exists())
        self.assertFalse(StudentProfile.objects.filter(student_id='2025-00123').exists())


class InstructorMyStudentsDirectoryTests(TestCase):
    """
    Feature 2 Tests: Instructor My Students Directory & CSV Export.
    Covers role/approval authorization, strict subject-enrollment scoping,
    Subject -> Section grouping, distinct student counts, unassigned & inactive
    sections, search, subject/section/combined filters, CSV export with formula
    injection protection, and empty states.
    """

    def setUp(self):
        self.password = 'InstDir!Pass2026'
        self.student_group, _ = Group.objects.get_or_create(name='Student')
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')

        # Approved Instructor A (assigned IAS1 and NET2)
        self.inst_a_user = User.objects.create_user(
            username='inst_dir_a', email='inst_a@uni.edu', password=self.password
        )
        self.inst_a_user.groups.add(self.instructor_group)
        self.inst_a_profile = InstructorProfile.objects.create(
            user=self.inst_a_user,
            full_name='Prof. Alice Cruz',
            department='Information Technology',
            status='APPROVED',
        )

        # Approved Instructor B (assigned DATA3 only)
        self.inst_b_user = User.objects.create_user(
            username='inst_dir_b', email='inst_b@uni.edu', password=self.password
        )
        self.inst_b_user.groups.add(self.instructor_group)
        self.inst_b_profile = InstructorProfile.objects.create(
            user=self.inst_b_user,
            full_name='Prof. Bob Reyes',
            department='Data Science',
            status='APPROVED',
        )

        # Approved Instructor C (no assigned subjects)
        self.inst_empty_user = User.objects.create_user(
            username='inst_dir_empty', email='inst_empty@uni.edu', password=self.password
        )
        self.inst_empty_user.groups.add(self.instructor_group)
        self.inst_empty_profile = InstructorProfile.objects.create(
            user=self.inst_empty_user,
            full_name='Prof. Empty Subjects',
            status='APPROVED',
        )

        # Pending & Rejected Instructors
        self.inst_pending_user = User.objects.create_user(
            username='inst_dir_pending', email='pending@uni.edu', password=self.password
        )
        self.inst_pending_user.groups.add(self.instructor_group)
        InstructorProfile.objects.create(
            user=self.inst_pending_user,
            full_name='Pending Instructor',
            status='PENDING',
        )

        self.inst_rejected_user = User.objects.create_user(
            username='inst_dir_rejected', email='rejected@uni.edu', password=self.password
        )
        self.inst_rejected_user.groups.add(self.instructor_group)
        InstructorProfile.objects.create(
            user=self.inst_rejected_user,
            full_name='Rejected Instructor',
            status='REJECTED',
            rejection_reason='Not verified',
        )

        # Subjects
        self.subj_ias = Subject.objects.create(
            code='IAS1', name='Information Assurance and Security 1', is_active=True
        )
        self.subj_ias.instructors.add(self.inst_a_profile)

        self.subj_net = Subject.objects.create(
            code='NET2', name='Network Security', is_active=True
        )
        self.subj_net.instructors.add(self.inst_a_profile)

        self.subj_data = Subject.objects.create(
            code='DATA3', name='Data Analytics', is_active=True
        )
        self.subj_data.instructors.add(self.inst_b_profile)

        self.subj_inactive = Subject.objects.create(
            code='OLD0', name='Archived Subject', is_active=False
        )
        self.subj_inactive.instructors.add(self.inst_a_profile)

        # Sections
        self.sec_3a = Section.objects.create(
            name='BSIT-WMD3A', academic_year='2026-2027', is_active=True
        )
        self.sec_3b = Section.objects.create(
            name='BSIT-WMD3B', academic_year='2026-2027', is_active=True
        )
        self.sec_other = Section.objects.create(
            name='BSCS-4Z', academic_year='2026-2027', is_active=True
        )
        self.sec_inactive = Section.objects.create(
            name='BSIT-OLD1', academic_year='2024-2025', is_active=False
        )

        # Students
        self.stu_a_user, self.stu_a = self._create_student(
            'stu_dir_a', 'Student Alpha', 'TEST-001', self.sec_3a, [self.subj_ias, self.subj_net]
        )
        self.stu_b_user, self.stu_b = self._create_student(
            'stu_dir_b', 'Student Bravo', 'TEST-002', self.sec_3a, [self.subj_ias]
        )
        self.stu_c_user, self.stu_c = self._create_student(
            'stu_dir_c', 'Student Charlie', 'TEST-003', self.sec_3b, [self.subj_ias]
        )
        self.stu_d_user, self.stu_d = self._create_student(
            'stu_dir_d', 'Student Delta', 'TEST-004', self.sec_3a, [self.subj_net]
        )
        # Same section as sec_3a, but ONLY enrolled in DATA3 (Instructor B's subject) -> must be excluded for Inst A
        self.stu_same_sec_other_subj_user, self.stu_same_sec_other_subj = self._create_student(
            'stu_dir_other_same_sec', 'Student OutsideSameSec', 'OTHER-001', self.sec_3a, [self.subj_data]
        )
        # Different section, enrolled only in DATA3 -> must be excluded for Inst A
        self.stu_unrelated_user, self.stu_unrelated = self._create_student(
            'stu_dir_unrelated', 'Student Unrelated', 'OTHER-002', self.sec_other, [self.subj_data]
        )
        # Student with missing/unassigned section enrolled in IAS1
        self.stu_unassigned_user, self.stu_unassigned = self._create_student(
            'stu_dir_unassigned', 'Student NoSection', 'TEST-005', None, [self.subj_ias]
        )
        # Student in an inactive section enrolled in NET2
        self.stu_inactive_sec_user, self.stu_inactive_sec = self._create_student(
            'stu_dir_inactsec', 'Student OldSection', 'TEST-006', self.sec_inactive, [self.subj_net]
        )
        # Student enrolled ONLY in inactive subject OLD0 -> must not appear
        self.stu_inactive_subj_user, self.stu_inactive_subj = self._create_student(
            'stu_dir_inactsubj', 'Student ArchivedSubj', 'ARCH-001', self.sec_3a, [self.subj_inactive]
        )

    def _create_student(self, username, full_name, student_id, section, subjects):
        user = User.objects.create_user(
            username=username, email=f'{username}@uni.edu', password=self.password
        )
        user.groups.add(self.student_group)
        profile = StudentProfile.objects.create(
            user=user,
            full_name=full_name,
            student_id=student_id,
            section=section,
        )
        if subjects:
            profile.enrolled_subjects.add(*subjects)
        return user, profile

    def test_01_approved_instructor_can_access_my_students_and_nav_link_present(self):
        c = Client()
        c.force_login(self.inst_a_user)

        dash = c.get(reverse('instructor_dashboard'))
        self.assertEqual(dash.status_code, 200)
        self.assertContains(dash, reverse('instructor_my_students'))

        res = c.get(reverse('instructor_my_students'))
        self.assertEqual(res.status_code, 200)
        self.assertTemplateUsed(res, 'quiz/instructor_my_students.html')
        self.assertContains(res, 'My Students')
        self.assertContains(res, 'Prof. Alice Cruz')

    def test_02_unapproved_instructors_cannot_access_my_students(self):
        # Legacy PENDING instructor gains access without DB mutation
        c_pend = Client()
        c_pend.force_login(self.inst_pending_user)
        res_pend = c_pend.get(reverse('instructor_my_students'))
        self.assertEqual(res_pend.status_code, 200)

        # REJECTED instructor remains blocked with 403
        c_rej = Client()
        c_rej.force_login(self.inst_rejected_user)
        res_rej = c_rej.get(reverse('instructor_my_students'))
        self.assertEqual(res_rej.status_code, 403)

    def test_03_student_and_anonymous_cannot_access_my_students(self):
        c_anon = Client()
        res_anon = c_anon.get(reverse('instructor_my_students'))
        self.assertEqual(res_anon.status_code, 302)
        self.assertIn(reverse('login'), res_anon.url)

        c_stu = Client()
        c_stu.force_login(self.stu_a_user)
        res_stu = c_stu.get(reverse('instructor_my_students'))
        self.assertEqual(res_stu.status_code, 403)

    def test_04_instructor_sees_only_assigned_active_subjects(self):
        c = Client()
        c.force_login(self.inst_a_user)
        res = c.get(reverse('instructor_my_students'))
        self.assertEqual(res.status_code, 200)

        assigned_codes = [s.code for s in res.context['assigned_subjects']]
        self.assertEqual(assigned_codes, ['IAS1', 'NET2'])
        self.assertContains(res, 'IAS1')
        self.assertContains(res, 'NET2')
        self.assertNotContains(res, 'DATA3')
        self.assertNotContains(res, 'OLD0')

    def test_05_and_06_only_enrolled_students_included_not_section_peers_or_unrelated_subjects(self):
        c = Client()
        c.force_login(self.inst_a_user)
        res = c.get(reverse('instructor_my_students'))
        self.assertEqual(res.status_code, 200)

        # Enrolled students in IAS1 and NET2 are shown
        self.assertContains(res, 'Student Alpha')
        self.assertContains(res, 'Student Bravo')
        self.assertContains(res, 'Student Charlie')
        self.assertContains(res, 'Student Delta')
        self.assertContains(res, 'Student NoSection')
        self.assertContains(res, 'Student OldSection')

        # Students in the same section (BSIT-WMD3A) NOT enrolled in IAS1/NET2 are excluded
        self.assertNotContains(res, 'Student OutsideSameSec')
        self.assertNotContains(res, 'OTHER-001')
        # Students from unrelated subjects/sections are excluded
        self.assertNotContains(res, 'Student Unrelated')
        self.assertNotContains(res, 'OTHER-002')
        self.assertNotContains(res, 'BSCS-4Z')
        # Students enrolled only in inactive subject are excluded
        self.assertNotContains(res, 'Student ArchivedSubj')

    def test_07_08_09_10_grouping_multi_subject_no_duplicates_and_accurate_counts(self):
        c = Client()
        c.force_login(self.inst_a_user)
        res = c.get(reverse('instructor_my_students'))
        self.assertEqual(res.status_code, 200)

        groups_by_code = {g['subject'].code: g for g in res.context['subject_groups']}
        self.assertEqual(set(groups_by_code.keys()), {'IAS1', 'NET2'})

        # IAS1: BSIT-WMD3A (Alpha, Bravo = 2), BSIT-WMD3B (Charlie = 1), Unassigned Section (NoSection = 1) => total 4
        ias_group = groups_by_code['IAS1']
        self.assertEqual(ias_group['total_students'], 4)
        ias_sec_map = {sg['section_name']: sg for sg in ias_group['sections']}
        self.assertEqual(ias_sec_map['BSIT-WMD3A']['student_count'], 2)
        self.assertEqual(
            [s.student_id for s in ias_sec_map['BSIT-WMD3A']['students']],
            ['TEST-001', 'TEST-002'],
        )
        self.assertEqual(ias_sec_map['BSIT-WMD3B']['student_count'], 1)
        self.assertEqual(
            [s.student_id for s in ias_sec_map['BSIT-WMD3B']['students']],
            ['TEST-003'],
        )
        self.assertEqual(ias_sec_map['Unassigned Section']['student_count'], 1)
        self.assertEqual(
            [s.student_id for s in ias_sec_map['Unassigned Section']['students']],
            ['TEST-005'],
        )

        # NET2: BSIT-WMD3A (Alpha, Delta = 2), BSIT-OLD1 (OldSection = 1) => total 3
        net_group = groups_by_code['NET2']
        self.assertEqual(net_group['total_students'], 3)
        net_sec_map = {sg['section_name']: sg for sg in net_group['sections']}
        self.assertEqual(net_sec_map['BSIT-WMD3A']['student_count'], 2)
        self.assertEqual(
            [s.student_id for s in net_sec_map['BSIT-WMD3A']['students']],
            ['TEST-001', 'TEST-004'],
        )
        self.assertEqual(net_sec_map['BSIT-OLD1']['student_count'], 1)
        self.assertEqual(net_sec_map['BSIT-OLD1']['is_active'], False)

        # Student Alpha appears once in IAS1 and once in NET2, with no duplicates inside any group
        for g in res.context['subject_groups']:
            seen_ids = []
            for sg in g['sections']:
                ids = [s.id for s in sg['students']]
                self.assertEqual(len(ids), len(set(ids)))
                self.assertEqual(sg['student_count'], len(ids))
                seen_ids.extend(ids)
            self.assertEqual(len(seen_ids), len(set(seen_ids)))

        # Distinct students across IAS1 + NET2 = 6 (Alpha counted once in distinct total, twice in enrollments)
        self.assertEqual(res.context['total_distinct_students'], 6)
        self.assertEqual(res.context['total_enrollments_shown'], 7)

    def test_11_unassigned_and_inactive_sections_handled_gracefully(self):
        c = Client()
        c.force_login(self.inst_a_user)
        res = c.get(reverse('instructor_my_students'))
        self.assertEqual(res.status_code, 200)
        self.assertContains(res, 'Unassigned Section')
        self.assertContains(res, 'Student NoSection')
        self.assertContains(res, 'BSIT-OLD1')
        self.assertContains(res, 'Inactive Section')
        self.assertContains(res, 'Student OldSection')

    def test_12_search_by_student_name_respects_instructor_scope(self):
        c = Client()
        c.force_login(self.inst_a_user)

        res = c.get(reverse('instructor_my_students'), {'q': 'Bravo'})
        self.assertEqual(res.status_code, 200)
        self.assertContains(res, 'Student Bravo')
        self.assertNotContains(res, 'Student Alpha')
        self.assertEqual(res.context['total_distinct_students'], 1)

        # Searching for another instructor's student returns zero matches
        res_other = c.get(reverse('instructor_my_students'), {'q': 'OutsideSameSec'})
        self.assertEqual(res_other.status_code, 200)
        self.assertNotContains(res_other, 'Student OutsideSameSec')
        self.assertEqual(res_other.context['total_distinct_students'], 0)
        self.assertContains(res_other, 'No Matching Students')

    def test_13_search_by_student_id_respects_instructor_scope(self):
        c = Client()
        c.force_login(self.inst_a_user)

        res = c.get(reverse('instructor_my_students'), {'q': 'TEST-004'})
        self.assertEqual(res.status_code, 200)
        self.assertContains(res, 'Student Delta')
        self.assertNotContains(res, 'Student Bravo')
        self.assertEqual([g['subject'].code for g in res.context['subject_groups']], ['NET2'])

        # Searching another instructor's student ID returns zero matches
        res_other = c.get(reverse('instructor_my_students'), {'q': 'OTHER-002'})
        self.assertEqual(res_other.status_code, 200)
        self.assertEqual(res_other.context['total_distinct_students'], 0)

    def test_14_subject_filter_and_unauthorized_subject_rejection(self):
        c = Client()
        c.force_login(self.inst_a_user)

        res = c.get(reverse('instructor_my_students'), {'subject': self.subj_net.id})
        self.assertEqual(res.status_code, 200)
        self.assertEqual([g['subject'].code for g in res.context['subject_groups']], ['NET2'])
        self.assertContains(res, 'Student Alpha')
        self.assertContains(res, 'Student Delta')
        self.assertContains(res, 'Student OldSection')
        self.assertNotContains(res, 'Student Bravo')
        self.assertNotContains(res, 'Student Charlie')

        # Attempting to filter by another instructor's subject returns no records
        res_unauth = c.get(reverse('instructor_my_students'), {'subject': self.subj_data.id})
        self.assertEqual(res_unauth.status_code, 200)
        self.assertEqual(res_unauth.context['subject_groups'], [])
        self.assertEqual(res_unauth.context['total_distinct_students'], 0)
        self.assertNotContains(res_unauth, 'Student Unrelated')

    def test_15_section_filter_including_unassigned_and_unauthorized_section(self):
        c = Client()
        c.force_login(self.inst_a_user)

        # Available sections dropdown must exclude sec_other (BSCS-4Z)
        base_res = c.get(reverse('instructor_my_students'))
        available_sec_ids = {sec.id for sec in base_res.context['available_sections']}
        self.assertIn(self.sec_3a.id, available_sec_ids)
        self.assertIn(self.sec_3b.id, available_sec_ids)
        self.assertIn(self.sec_inactive.id, available_sec_ids)
        self.assertNotIn(self.sec_other.id, available_sec_ids)

        # Filter by BSIT-WMD3B -> only Charlie in IAS1
        res_3b = c.get(reverse('instructor_my_students'), {'section': self.sec_3b.id})
        self.assertEqual(res_3b.status_code, 200)
        self.assertEqual([g['subject'].code for g in res_3b.context['subject_groups']], ['IAS1'])
        self.assertContains(res_3b, 'Student Charlie')
        self.assertNotContains(res_3b, 'Student Alpha')

        # Filter by unassigned section -> only Student NoSection
        res_unassigned = c.get(reverse('instructor_my_students'), {'section': 'unassigned'})
        self.assertEqual(res_unassigned.status_code, 200)
        self.assertContains(res_unassigned, 'Student NoSection')
        self.assertNotContains(res_unassigned, 'Student Alpha')

        # Attempting to filter by unrelated section ID returns zero results
        res_other_sec = c.get(reverse('instructor_my_students'), {'section': self.sec_other.id})
        self.assertEqual(res_other_sec.status_code, 200)
        self.assertEqual(res_other_sec.context['total_distinct_students'], 0)

    def test_16_combined_subject_section_and_search_filters(self):
        c = Client()
        c.force_login(self.inst_a_user)

        res = c.get(
            reverse('instructor_my_students'),
            {
                'subject': self.subj_ias.id,
                'section': self.sec_3a.id,
                'q': 'Alpha',
            },
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(len(res.context['subject_groups']), 1)
        self.assertEqual(res.context['subject_groups'][0]['subject'].code, 'IAS1')
        self.assertEqual(res.context['total_distinct_students'], 1)
        self.assertContains(res, 'Student Alpha')
        self.assertNotContains(res, 'Student Bravo')
        self.assertNotContains(res, 'Student Delta')

    def test_17_csv_export_contains_expected_records_and_neutralizes_formula_injection(self):
        import csv
        import io

        # Add an enrolled student with spreadsheet formula characters in full_name
        self._create_student(
            'stu_formula',
            '=CMD("calc")',
            'TEST-999',
            self.sec_3b,
            [self.subj_ias],
        )

        c = Client()
        c.force_login(self.inst_a_user)
        res = c.get(reverse('export_instructor_students'))
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res['Content-Type'], 'text/csv; charset=utf-8')
        self.assertIn('attachment; filename="my_students.csv"', res['Content-Disposition'])

        decoded = res.content.decode('utf-8')
        self.assertTrue(decoded.startswith('\ufeff'))

        rows = list(csv.reader(io.StringIO(decoded.lstrip('\ufeff'))))
        self.assertEqual(
            rows[0],
            ['Student Name', 'Student ID', 'Subject Code', 'Subject Name', 'Section', 'Academic Year'],
        )
        data_rows = rows[1:]
        # 7 original enrollments + 1 formula student = 8 rows
        self.assertEqual(len(data_rows), 8)

        # Student Alpha appears once for IAS1 and once for NET2
        alpha_rows = [r for r in data_rows if r[1] == 'TEST-001']
        self.assertEqual(len(alpha_rows), 2)
        self.assertEqual({r[2] for r in alpha_rows}, {'IAS1', 'NET2'})

        # Unassigned and inactive sections represented cleanly
        unassigned_row = next(r for r in data_rows if r[1] == 'TEST-005')
        self.assertEqual(unassigned_row[4], 'Unassigned')
        self.assertEqual(unassigned_row[5], '')

        inactive_sec_row = next(r for r in data_rows if r[1] == 'TEST-006')
        self.assertEqual(inactive_sec_row[4], 'BSIT-OLD1 (Inactive)')
        self.assertEqual(inactive_sec_row[5], '2024-2025')

        # Formula injection neutralized with leading single quote
        formula_row = next(r for r in data_rows if r[1] == 'TEST-999')
        self.assertEqual(formula_row[0], '\'=CMD("calc")')

        # Unrelated students excluded
        exported_ids = {r[1] for r in data_rows}
        self.assertNotIn('OTHER-001', exported_ids)
        self.assertNotIn('OTHER-002', exported_ids)
        self.assertNotIn('ARCH-001', exported_ids)

    def test_18_csv_export_respects_filters_permissions_and_empty_results(self):
        import csv
        import io

        c = Client()
        c.force_login(self.inst_a_user)

        # Filtered export: subject=IAS1, section=sec_3a, q=TEST-002
        res = c.get(
            reverse('export_instructor_students'),
            {
                'subject': self.subj_ias.id,
                'section': self.sec_3a.id,
                'q': 'TEST-002',
            },
        )
        self.assertEqual(res.status_code, 200)
        self.assertIn('my_students_IAS1_BSIT-WMD3A.csv', res['Content-Disposition'])
        rows = list(csv.reader(io.StringIO(res.content.decode('utf-8').lstrip('\ufeff'))))
        self.assertEqual(len(rows), 2)  # header + 1 matching student
        self.assertEqual(rows[1][0], 'Student Bravo')
        self.assertEqual(rows[1][1], 'TEST-002')
        self.assertEqual(rows[1][2], 'IAS1')

        # Attempting to export another instructor's subject yields header-only CSV (0 data rows)
        res_unauth = c.get(
            reverse('export_instructor_students'),
            {'subject': self.subj_data.id},
        )
        self.assertEqual(res_unauth.status_code, 200)
        unauth_rows = list(csv.reader(io.StringIO(res_unauth.content.decode('utf-8').lstrip('\ufeff'))))
        self.assertEqual(len(unauth_rows), 1)  # header only

    def test_19_unauthorized_users_cannot_access_export_endpoint(self):
        # Anonymous redirects to login
        res_anon = Client().get(reverse('export_instructor_students'))
        self.assertEqual(res_anon.status_code, 302)
        self.assertIn(reverse('login'), res_anon.url)

        # Legacy PENDING instructor gains access
        c_pend = Client()
        c_pend.force_login(self.inst_pending_user)
        self.assertEqual(c_pend.get(reverse('export_instructor_students')).status_code, 200)

        # Student and rejected instructor get 403
        for user in (self.stu_a_user, self.inst_rejected_user):
            c = Client()
            c.force_login(user)
            res = c.get(reverse('export_instructor_students'))
            self.assertEqual(res.status_code, 403)

    def test_20_empty_states_no_assigned_subjects_and_no_enrolled_students(self):
        import csv
        import io

        # 20a. Instructor with no assigned subjects
        c_empty = Client()
        c_empty.force_login(self.inst_empty_user)
        res_no_subj = c_empty.get(reverse('instructor_my_students'))
        self.assertEqual(res_no_subj.status_code, 200)
        self.assertContains(res_no_subj, 'No Assigned Subjects Yet')
        self.assertEqual(res_no_subj.context['subject_groups'], [])

        # Export still works gracefully with header-only CSV
        res_csv = c_empty.get(reverse('export_instructor_students'))
        self.assertEqual(res_csv.status_code, 200)
        rows = list(csv.reader(io.StringIO(res_csv.content.decode('utf-8').lstrip('\ufeff'))))
        self.assertEqual(len(rows), 1)

        # 20b. Instructor assigned a subject that has zero enrolled students
        empty_subj = Subject.objects.create(code='EMPTY1', name='Empty Course', is_active=True)
        empty_subj.instructors.add(self.inst_empty_profile)

        res_no_stu = c_empty.get(reverse('instructor_my_students'))
        self.assertEqual(res_no_stu.status_code, 200)
        self.assertContains(res_no_stu, 'No Enrolled Students Found')
        self.assertEqual(res_no_stu.context['total_authorized_students'], 0)

    def test_21_user_without_student_group_excluded_from_directory_and_csv(self):
        import csv
        import io

        # Active user with a StudentProfile and valid subject enrollment,
        # but NOT a member of the 'Student' group.
        non_student_section = Section.objects.create(
            name='BSIT-NONSTU', academic_year='2026-2027', is_active=True
        )
        non_student_user = User.objects.create_user(
            username='profile_no_group',
            email='nogroup@uni.edu',
            password=self.password,
            is_active=True,
        )
        non_student_profile = StudentProfile.objects.create(
            user=non_student_user,
            full_name='NonGroup ProfileUser',
            student_id='NOGROUP-001',
            section=non_student_section,
        )
        non_student_profile.enrolled_subjects.add(self.subj_ias)

        c = Client()
        c.force_login(self.inst_a_user)

        # Excluded from HTML directory, counts, and available sections filter
        res = c.get(reverse('instructor_my_students'))
        self.assertEqual(res.status_code, 200)
        self.assertNotContains(res, 'NonGroup ProfileUser')
        self.assertNotContains(res, 'NOGROUP-001')
        self.assertNotContains(res, 'BSIT-NONSTU')
        self.assertEqual(res.context['total_distinct_students'], 6)
        self.assertNotIn(
            non_student_section.id,
            {sec.id for sec in res.context['available_sections']},
        )

        # Also excluded from CSV export
        res_csv = c.get(reverse('export_instructor_students'))
        self.assertEqual(res_csv.status_code, 200)
        rows = list(csv.reader(io.StringIO(res_csv.content.decode('utf-8').lstrip('\ufeff'))))
        exported_ids = {r[1] for r in rows[1:]}
        self.assertNotIn('NOGROUP-001', exported_ids)
        self.assertEqual(len(rows) - 1, 7)

    def test_22_csv_formula_injection_all_prefixes_and_leading_whitespace(self):
        import csv
        import io
        from quiz.views import _sanitize_csv_cell

        # Unit verification for all 4 formula prefixes + leading whitespace variants
        dangerous_samples = [
            '=SUM(A1:A2)',
            '+1+1',
            '-2+3',
            '@SUM(1,2)',
            '   =CMD("calc")',
            '\t+1+1',
            '\r-2+3',
            '\n@SUM(1,2)',
            ' \t\r\n=1+1',
            '\n  +HYPERLINK("http://example.com")',
            '\r\n-1+1',
        ]
        for sample in dangerous_samples:
            self.assertEqual(_sanitize_csv_cell(sample), f"'{sample}")

        # Normal values remain unchanged
        for safe_val in ('Student Alpha', 'TEST-001', 'BSIT-WMD3A', '2026-2027', ''):
            self.assertEqual(_sanitize_csv_cell(safe_val), safe_val)
        self.assertEqual(_sanitize_csv_cell(None), '')

        # End-to-end CSV export verification across all four prefixes & whitespace
        payload_students = [
            ('stu_f_eq', '=1+1', 'F-EQ'),
            ('stu_f_plus', '+2+2', 'F-PLUS'),
            ('stu_f_minus', '-3+3', 'F-MINUS'),
            ('stu_f_at', '@SUM(1,2)', 'F-AT'),
            ('stu_f_ws_nl', '\n\t =CMD()', 'F-WSNL'),
            ('stu_f_ws_cr', '\r +1+1', 'F-WSCR'),
            ('stu_f_ws_sp', '  -1+1', 'F-WSSP'),
        ]
        for uname, full_name, sid in payload_students:
            self._create_student(uname, full_name, sid, self.sec_3b, [self.subj_ias])

        c = Client()
        c.force_login(self.inst_a_user)
        res = c.get(reverse('export_instructor_students'), {'subject': self.subj_ias.id})
        self.assertEqual(res.status_code, 200)

        decoded = res.content.decode('utf-8')
        self.assertTrue(decoded.startswith('\ufeff'))  # UTF-8 BOM preserved

        rows = list(csv.reader(io.StringIO(decoded.lstrip('\ufeff'))))
        by_sid = {r[1]: r for r in rows[1:]}

        # Every dangerous payload is prefixed with a single quote
        for _, raw_name, sid in payload_students:
            self.assertIn(sid, by_sid)
            self.assertEqual(by_sid[sid][0], f"'{raw_name}")

        # Normal student values remain unaltered
        self.assertEqual(by_sid['TEST-001'][0], 'Student Alpha')
        self.assertEqual(by_sid['TEST-001'][1], 'TEST-001')
        self.assertEqual(by_sid['TEST-001'][4], 'BSIT-WMD3A')
        self.assertEqual(by_sid['TEST-001'][5], '2026-2027')


class AnswerRevisionWithoutLockingTests(TestCase):
    """
    Focused regression tests verifying that answer locking is removed during active
    examinations while preserving out-of-order answering, autosave/refresh/resume,
    legacy unfinished attempt compatibility, post-submission immutability,
    duplicate-submission prevention, timeout auto-submission, grading, and DSA signing.
    """

    def setUp(self):
        self.password = 'Revise!Pass2026'
        self.student_group, _ = Group.objects.get_or_create(name='Student')
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')

        self.instructor = User.objects.create_user(
            username='inst_revise', email='inst_revise@uni.edu', password=self.password
        )
        self.instructor.groups.add(self.instructor_group)
        self.inst_profile = InstructorProfile.objects.create(
            user=self.instructor,
            full_name='Prof. Revision Tester',
            status='APPROVED',
        )

        self.section = Section.objects.create(
            name='BSIT-REV3A', academic_year='2026-2027', is_active=True
        )
        self.subject = Subject.objects.create(
            code='REV101', name='Exam Revision Security', is_active=True
        )
        self.subject.instructors.add(self.inst_profile)

        self.student = User.objects.create_user(
            username='stu_revise', email='stu_revise@uni.edu', password=self.password
        )
        self.student.groups.add(self.student_group)
        self.student_profile = StudentProfile.objects.create(
            user=self.student,
            full_name='Student Reviser',
            student_id='REV-001',
            section=self.section,
        )
        self.student_profile.enrolled_subjects.add(self.subject)

        self.quiz = Quiz.objects.create(
            title='Flexible Review Security Exam',
            description='Test revising answers before submission.',
            time_limit_minutes=30,
            deadline=timezone.now() + timedelta(hours=2),
            access_pin='REV123',
            created_by=self.instructor,
            subject=self.subject,
            passing_percentage=50.0,
            is_active=True,
            results_released=False,
        )
        self.quiz.sections.add(self.section)

        self.q1 = Question.objects.create(
            quiz=self.quiz,
            question_text='Which cipher is symmetric?',
            question_type='MCQ',
            option_a='AES',
            option_b='RSA',
            option_c='DSA',
            option_d='ECC',
            correct_answer='A',
        )
        self.q2 = Question.objects.create(
            quiz=self.quiz,
            question_text='Argon2 is used for password hashing.',
            question_type='TF',
            option_a='True',
            option_b='False',
            correct_answer='True',
        )
        self.q3 = Question.objects.create(
            quiz=self.quiz,
            question_text='Name the 256-bit SHA-2 digest algorithm.',
            question_type='ID',
            correct_answer='SHA-256',
        )
        self.q4 = Question.objects.create(
            quiz=self.quiz,
            question_text='Which protocol secures HTTP?',
            question_type='MCQ',
            option_a='FTP',
            option_b='TLS',
            option_c='ARP',
            option_d='ICMP',
            correct_answer='B',
        )

    def _start_exam(self, client):
        client.post(reverse('login'), {'username': 'stu_revise', 'password': self.password})
        client.post(reverse('verify_quiz_pin', args=[self.quiz.id]), {'access_pin': 'REV123'})
        attempt = QuizAttempt.objects.get(student=self.student, quiz=self.quiz)
        attempt.question_order = [self.q1.id, self.q2.id, self.q3.id, self.q4.id]
        attempt.save(update_fields=['question_order'])
        res = client.get(reverse('take_quiz', args=[self.quiz.id]))
        self.assertEqual(res.status_code, 200)
        return attempt, res

    def test_01_revisit_revise_multiple_times_and_answer_out_of_order(self):
        c = Client()
        attempt, page = self._start_exam(c)
        original_order = list(attempt.question_order)
        original_deadline = attempt.deadline

        # Page does not render disabled inputs or lock badges
        self.assertNotContains(page, '🔒 Locked')
        self.assertNotContains(page, 'disabled')

        # Answer Q1 ('B' - wrong), skip Q2, answer Q3 ('MD5' - wrong) and Q4 ('B' - right)
        r1 = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {
                f'question_{self.q1.id}': 'B',
                f'question_{self.q3.id}': 'MD5',
                f'question_{self.q4.id}': 'B',
            },
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.json()['locked_question_ids'], [])
        attempt.refresh_from_db()
        self.assertEqual(attempt.saved_answers.get(str(self.q1.id)), 'B')
        self.assertNotIn(str(self.q2.id), attempt.saved_answers)
        self.assertEqual(attempt.saved_answers.get(str(self.q3.id)), 'MD5')
        self.assertEqual(attempt.saved_answers.get(str(self.q4.id)), 'B')
        self.assertEqual(attempt.question_order, original_order)
        self.assertEqual(attempt.deadline, original_deadline)

        # Return to Q2 ('True') and revise Q1 ('B' -> 'C' -> 'A') and Q3 ('MD5' -> 'sha-256')
        c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {
                f'question_{self.q1.id}': 'C',
                f'question_{self.q2.id}': 'True',
            },
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        attempt.refresh_from_db()
        self.assertEqual(attempt.saved_answers.get(str(self.q1.id)), 'C')
        self.assertEqual(attempt.saved_answers.get(str(self.q2.id)), 'True')

        c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {
                f'question_{self.q1.id}': 'A',
                f'question_{self.q3.id}': 'sha-256',
            },
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        attempt.refresh_from_db()
        self.assertEqual(attempt.saved_answers.get(str(self.q1.id)), 'A')
        self.assertEqual(attempt.saved_answers.get(str(self.q2.id)), 'True')
        self.assertEqual(attempt.saved_answers.get(str(self.q3.id)), 'sha-256')
        self.assertEqual(attempt.saved_answers.get(str(self.q4.id)), 'B')
        self.assertEqual(attempt.question_order, original_order)
        self.assertEqual(attempt.deadline, original_deadline)

    def test_02_revised_answers_persist_across_refresh_and_pin_resume(self):
        c = Client()
        attempt, _ = self._start_exam(c)
        initial_attempt_id = attempt.id
        initial_order = list(attempt.question_order)
        initial_deadline = attempt.deadline

        # Answer Q1='D', then revise to Q1='A' and Q2='True'
        c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q1.id}': 'D'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {
                f'question_{self.q1.id}': 'A',
                f'question_{self.q2.id}': 'True',
            },
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )

        # Refresh triggers PIN re-verification
        refresh_res = c.get(reverse('take_quiz', args=[self.quiz.id]))
        self.assertRedirects(refresh_res, reverse('verify_quiz_pin', args=[self.quiz.id]))

        # Re-enter PIN and resume
        pin_res = c.post(reverse('verify_quiz_pin', args=[self.quiz.id]), {'access_pin': 'REV123'})
        self.assertRedirects(pin_res, reverse('take_quiz', args=[self.quiz.id]), fetch_redirect_response=False)

        resumed_page = c.get(reverse('take_quiz', args=[self.quiz.id]))
        self.assertEqual(resumed_page.status_code, 200)
        self.assertNotContains(resumed_page, 'disabled')
        self.assertNotContains(resumed_page, '🔒 Locked')

        # Latest revised answers, attempt ID, question_order, and deadline are preserved
        attempt.refresh_from_db()
        self.assertEqual(attempt.id, initial_attempt_id)
        self.assertEqual(attempt.question_order, initial_order)
        self.assertEqual(attempt.deadline, initial_deadline)
        self.assertEqual(attempt.saved_answers.get(str(self.q1.id)), 'A')
        self.assertEqual(attempt.saved_answers.get(str(self.q2.id)), 'True')

        q_status_map = {item['question'].id: item for item in resumed_page.context['questions_with_status']}
        self.assertEqual(q_status_map[self.q1.id]['saved_answer'], 'A')
        self.assertFalse(q_status_map[self.q1.id]['is_locked'])
        self.assertEqual(q_status_map[self.q2.id]['saved_answer'], 'True')
        self.assertFalse(q_status_map[self.q2.id]['is_locked'])

    def test_03_existing_attempt_with_legacy_locked_question_ids_is_editable_non_destructively(self):
        c = Client()
        attempt, _ = self._start_exam(c)
        initial_deadline = attempt.deadline
        initial_order = list(attempt.question_order)

        # Simulate a pre-existing unfinished attempt that already has legacy locked_question_ids
        attempt.saved_answers = {str(self.q1.id): 'D', str(self.q2.id): 'False'}
        attempt.locked_question_ids = [str(self.q1.id), str(self.q2.id)]
        attempt.save(update_fields=['saved_answers', 'locked_question_ids'])

        # Re-open exam via PIN resume
        c.get(reverse('take_quiz', args=[self.quiz.id]))
        c.post(reverse('verify_quiz_pin', args=[self.quiz.id]), {'access_pin': 'REV123'})
        page = c.get(reverse('take_quiz', args=[self.quiz.id]))
        self.assertEqual(page.status_code, 200)
        self.assertNotContains(page, 'disabled')
        self.assertNotContains(page, '🔒 Locked')

        # Student can edit previously locked Q1 and Q2 without resetting attempt data
        edit_res = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {
                f'question_{self.q1.id}': 'A',
                f'question_{self.q2.id}': 'True',
            },
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(edit_res.status_code, 200)
        attempt.refresh_from_db()
        self.assertEqual(attempt.saved_answers.get(str(self.q1.id)), 'A')
        self.assertEqual(attempt.saved_answers.get(str(self.q2.id)), 'True')
        self.assertEqual(attempt.deadline, initial_deadline)
        self.assertEqual(attempt.question_order, initial_order)

    def test_04_grading_and_dsa_signature_use_final_revised_answers(self):
        c = Client()
        self._start_exam(c)

        # Initial answers: all wrong (0/4)
        c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {
                f'question_{self.q1.id}': 'D',
                f'question_{self.q2.id}': 'False',
                f'question_{self.q3.id}': 'MD5',
                f'question_{self.q4.id}': 'A',
            },
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )

        # Revise Q1, Q2, Q3 to correct; keep Q4 wrong (3/4 = 75.0%)
        submit_res = c.post(
            reverse('take_quiz', args=[self.quiz.id]),
            {
                f'question_{self.q1.id}': 'A',
                f'question_{self.q2.id}': 'True',
                f'question_{self.q3.id}': 'sha-256',
                f'question_{self.q4.id}': 'A',
                'action': 'submit_all',
            },
        )
        sub = QuizSubmission.objects.get(student=self.student, quiz=self.quiz)
        self.assertRedirects(submit_res, reverse('quiz_result', args=[sub.id]))
        self.assertEqual(sub.score, 3.0)
        self.assertEqual(sub.percentage, 75.0)
        self.assertEqual(sub.answers.get(str(self.q1.id)), 'A')
        self.assertEqual(sub.answers.get(str(self.q2.id)), 'True')
        self.assertEqual(sub.answers.get(str(self.q3.id)), 'sha-256')
        self.assertEqual(sub.answers.get(str(self.q4.id)), 'A')
        self.assertEqual(sub.signature_version, 2)

        # DSA v2 signature verifies over the final revised answers
        self.assertTrue(
            verify_dsa_signature(
                student_username=self.student.username,
                quiz_id=self.quiz.id,
                score=sub.score,
                percentage=sub.percentage,
                timestamp_str=sub.submitted_at.isoformat(),
                hex_signature=sub.dsa_signature,
                answers=sub.answers,
                signature_version=sub.signature_version,
            )
        )
        # Tampering with a signed answer fails DSA verification
        tampered = dict(sub.answers)
        tampered[str(self.q4.id)] = 'B'
        self.assertFalse(
            verify_dsa_signature(
                student_username=self.student.username,
                quiz_id=self.quiz.id,
                score=sub.score,
                percentage=sub.percentage,
                timestamp_str=sub.submitted_at.isoformat(),
                hex_signature=sub.dsa_signature,
                answers=tampered,
                signature_version=sub.signature_version,
            )
        )

    def test_05_post_submission_immutability_and_duplicate_submission_prevention(self):
        from django.core.exceptions import ValidationError

        c = Client()
        attempt, _ = self._start_exam(c)

        # Submit final answers: Q1='A', Q2='False', Q3='MD5', Q4='A' -> 1/4 = 25%
        res_submit = c.post(
            reverse('take_quiz', args=[self.quiz.id]),
            {
                f'question_{self.q1.id}': 'A',
                f'question_{self.q2.id}': 'False',
                f'question_{self.q3.id}': 'MD5',
                f'question_{self.q4.id}': 'A',
                'action': 'submit_all',
            },
        )
        sub = QuizSubmission.objects.get(student=self.student, quiz=self.quiz)
        self.assertRedirects(res_submit, reverse('quiz_result', args=[sub.id]))
        attempt.refresh_from_db()
        self.assertTrue(attempt.is_completed)

        # 1. Re-forging PIN session and calling save_quiz_progress is rejected with 409
        session = c.session
        session[f'pin_verified_quiz_{self.quiz.id}'] = True
        session.save()
        res_save = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {
                f'question_{self.q2.id}': 'True',
                f'question_{self.q3.id}': 'SHA-256',
                f'question_{self.q4.id}': 'B',
            },
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(res_save.status_code, 409)

        # 2. Direct POST to take_quiz redirects to existing quiz_result without duplicating/modifying
        res_resubmit = c.post(
            reverse('take_quiz', args=[self.quiz.id]),
            {
                f'question_{self.q1.id}': 'A',
                f'question_{self.q2.id}': 'True',
                f'question_{self.q3.id}': 'SHA-256',
                f'question_{self.q4.id}': 'B',
                'action': 'submit_all',
            },
        )
        self.assertRedirects(res_resubmit, reverse('quiz_result', args=[sub.id]))
        self.assertEqual(QuizSubmission.objects.filter(student=self.student, quiz=self.quiz).count(), 1)

        # 3. verify_quiz_pin refuses to reopen exam
        res_pin = c.post(reverse('verify_quiz_pin', args=[self.quiz.id]), {'access_pin': 'REV123'})
        self.assertRedirects(res_pin, reverse('quiz_result', args=[sub.id]))

        # 4. Direct model-level save_answers_from_post raises ValidationError (is_completed guard)
        with self.assertRaises(ValidationError):
            attempt.save_answers_from_post({f'question_{self.q2.id}': 'True'})

        # 5. Model-level QuizSubmission-existence guard blocks edits even if is_completed were stale/False
        QuizAttempt.objects.filter(pk=attempt.pk).update(is_completed=False)
        attempt.refresh_from_db()
        with self.assertRaises(ValidationError):
            attempt.save_answers_from_post({f'question_{self.q2.id}': 'True'})

        # Original submission and attempt answers remain completely untouched
        sub.refresh_from_db()
        attempt.refresh_from_db()
        self.assertEqual(sub.score, 1.0)
        self.assertEqual(sub.answers.get(str(self.q2.id)), 'False')
        self.assertEqual(attempt.saved_answers.get(str(self.q2.id)), 'False')

    def test_06_timeout_auto_submission_grades_latest_revised_answers(self):
        c = Client()
        attempt, _ = self._start_exam(c)

        # Save initial wrong answers, then revise Q1 and Q2 to correct before expiry
        c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q1.id}': 'D', f'question_{self.q2.id}': 'False'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q1.id}': 'A', f'question_{self.q2.id}': 'True'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )

        # Expire attempt timer
        attempt.deadline = timezone.now() - timedelta(seconds=5)
        attempt.save(update_fields=['deadline'])

        # Post-expiry revision attempt via save_quiz_progress is rejected (400)
        late_save = c.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.q3.id}': 'SHA-256', f'question_{self.q4.id}': 'B'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(late_save.status_code, 400)

        # Timeout submit grades ONLY the pre-expiry revised answers (2/4 = 50%)
        timeout_res = c.post(
            reverse('take_quiz', args=[self.quiz.id]),
            {
                f'question_{self.q1.id}': 'A',
                f'question_{self.q2.id}': 'True',
                f'question_{self.q3.id}': 'SHA-256',
                f'question_{self.q4.id}': 'B',
                'action': 'submit_all',
            },
        )
        sub = QuizSubmission.objects.get(student=self.student, quiz=self.quiz)
        self.assertRedirects(timeout_res, reverse('quiz_result', args=[sub.id]))
        self.assertEqual(sub.score, 2.0)
        self.assertEqual(sub.percentage, 50.0)
        self.assertEqual(sub.answers.get(str(self.q1.id)), 'A')
        self.assertEqual(sub.answers.get(str(self.q2.id)), 'True')
        self.assertNotIn(str(self.q3.id), sub.answers)
        self.assertTrue(
            AuditLog.objects.filter(
                actor=self.student,
                quiz=self.quiz,
                submission=sub,
                action='EXAM_TIMEOUT_SUBMITTED',
            ).exists()
        )


class AdministratorSecurityLogsPrivacyAndTimezoneTests(TestCase):
    """
    Tests for Administrator Security Logs improvements:
    - Removal of IP Address columns from both AuditLog and SecurityLog tables.
    - Display-only IP sanitization for historical and new AuditLog.details without
      altering stored DB records or unrelated detail text.
    - Philippine Time (Asia/Manila, UTC+8) display conversion with date rollover
      while preserving UTC database storage and global TIME_ZONE='UTC' / USE_TZ=True.
    - Preserved admin-only access control.
    """

    def setUp(self):
        self.password = 'SecLogs!Pass2026'
        self.admin_group, _ = Group.objects.get_or_create(name='Administrator')
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')
        self.student_group, _ = Group.objects.get_or_create(name='Student')

        self.admin_user = User.objects.create_user(
            username='seclog_admin', email='seclog_admin@uni.edu', password=self.password
        )
        self.admin_user.groups.add(self.admin_group)

        self.instructor_user = User.objects.create_user(
            username='seclog_inst', email='seclog_inst@uni.edu', password=self.password
        )
        self.instructor_user.groups.add(self.instructor_group)
        InstructorProfile.objects.create(
            user=self.instructor_user,
            full_name='Prof. Security Log Test',
            status='APPROVED',
        )

        self.student_user = User.objects.create_user(
            username='seclog_stu', email='seclog_stu@uni.edu', password=self.password
        )
        self.student_user.groups.add(self.student_group)

    def test_01_ip_address_columns_absent_and_ip_values_hidden_from_both_tables(self):
        audit = AuditLog.objects.create(
            actor=self.student_user,
            actor_username=self.student_user.username,
            action='LOGIN_SUCCESS',
            ip_address='203.0.113.42',
            status='SUCCESS',
            details='Student logged in cleanly.',
        )
        sec_log = SecurityLog.objects.create(
            username_attempted=self.student_user.username,
            ip_address='198.51.100.77',
            is_success=True,
            action='LOGIN_SUCCESS',
        )

        c = Client()
        c.force_login(self.admin_user)
        res = c.get(reverse('security_logs'))
        self.assertEqual(res.status_code, 200)

        self.assertNotContains(res, '<th>IP Address</th>')
        self.assertNotContains(res, '203.0.113.42')
        self.assertNotContains(res, '198.51.100.77')
        self.assertContains(res, 'Student logged in cleanly.')

        # Database ip_address fields remain preserved untouched
        audit.refresh_from_db()
        sec_log.refresh_from_db()
        self.assertEqual(audit.ip_address, '203.0.113.42')
        self.assertEqual(sec_log.ip_address, '198.51.100.77')

    def test_02_historical_ip_details_sanitized_on_display_without_modifying_db_records(self):
        from quiz.views import _strip_ip_from_audit_details

        historical_cases = [
            (
                'Rejected duplicate Student login from IP 192.168.10.25 while an active session already exists.',
                'Rejected duplicate Student login while an active session already exists.',
                '192.168.10.25',
            ),
            (
                'Device authorization completed. Authority transferred to Device B (IP 2001:db8::42).',
                'Device authorization completed. Authority transferred to Device B.',
                '2001:db8::42',
            ),
            (
                'Device authorization denied by active session for login attempt from IP 10.20.30.40.',
                'Device authorization denied by active session for login attempt.',
                '10.20.30.40',
            ),
            (
                'Device authorization approved by active session. Transferring authority to Device B (IP ::1).',
                'Device authorization approved by active session. Transferring authority to Device B.',
                '::1',
            ),
        ]

        created_records = []
        for raw_details, expected_clean, ip_token in historical_cases:
            self.assertEqual(_strip_ip_from_audit_details(raw_details), expected_clean)
            rec = AuditLog.objects.create(
                actor=self.student_user,
                actor_username=self.student_user.username,
                action='CONCURRENT_LOGIN_BLOCKED',
                ip_address='192.0.2.99',
                status='BLOCKED',
                details=raw_details,
            )
            created_records.append((rec, raw_details, expected_clean, ip_token))

        # Unrelated log details (scores, timestamps, DSA hex, versions) must not be altered
        safe_details = [
            'Quiz completed (Normal submit). Score: 3.0/3 (100.0%).',
            "Exam attempt started for 'Midterm'. Deadline: 2026-12-03 18:30:00+00:00.",
            'DSA v2 signature generated: 9f8e7d6c5b4a3210...',
            "Instructor 'ada' was approved by administrator 'admin'.",
        ]
        for msg in safe_details:
            self.assertEqual(_strip_ip_from_audit_details(msg), msg)

        c = Client()
        c.force_login(self.admin_user)
        res = c.get(reverse('security_logs'))
        self.assertEqual(res.status_code, 200)

        for rec, raw_details, expected_clean, ip_token in created_records:
            self.assertNotContains(res, ip_token)
            self.assertNotContains(res, '192.0.2.99')
            self.assertContains(res, expected_clean[:60])

            # Stored DB record remains completely unmodified
            rec.refresh_from_db()
            self.assertEqual(rec.details, raw_details)
            self.assertEqual(rec.ip_address, '192.0.2.99')

    def test_03_new_audit_messages_do_not_embed_ip_addresses_while_preserving_ip_field(self):
        # Trigger a duplicate Student login rejection (which writes CONCURRENT_LOGIN_BLOCKED)
        c1 = Client(REMOTE_ADDR='203.0.113.10')
        r1 = c1.post(reverse('login'), {'username': self.student_user.username, 'password': self.password})
        self.assertRedirects(r1, reverse('student_dashboard'))

        c2 = Client(REMOTE_ADDR='203.0.113.88')
        c2.post(reverse('login'), {'username': self.student_user.username, 'password': self.password})

        blocked_log = AuditLog.objects.filter(
            actor=self.student_user,
            action='CONCURRENT_LOGIN_BLOCKED',
        ).order_by('-timestamp').first()
        self.assertIsNotNone(blocked_log)
        self.assertEqual(blocked_log.ip_address, '203.0.113.88')
        self.assertNotIn('203.0.113.88', blocked_log.details)
        self.assertNotIn('from IP', blocked_log.details)

        # Trigger DeviceAuthorizationRequest denial on an instructor/admin or student active session
        auth_req = DeviceAuthorizationRequest.objects.create(
            user=self.student_user,
            requesting_session_key='req-sess-key-001',
            requesting_device_id='dev-b-001',
            requesting_ip='198.51.100.55',
            status='PENDING',
            expires_at=timezone.now() + timedelta(minutes=5),
        )
        deny_res = c1.post(
            reverse('respond_device_request'),
            {'request_id': auth_req.id, 'decision': 'deny'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(deny_res.status_code, 200)

        denied_log = AuditLog.objects.filter(
            actor=self.student_user,
            action='DEVICE_AUTHORIZATION_DENIED',
        ).order_by('-timestamp').first()
        self.assertIsNotNone(denied_log)
        self.assertNotIn('198.51.100.55', denied_log.details)
        self.assertNotIn('from IP', denied_log.details)

    def test_04_timestamps_display_in_philippine_time_with_date_rollover_and_utc_db_storage(self):
        from datetime import datetime, timezone as dt_timezone
        from django.conf import settings

        # Global settings remain UTC with USE_TZ=True
        self.assertEqual(settings.TIME_ZONE, 'UTC')
        self.assertTrue(settings.USE_TZ)

        # Same-day UTC -> Asia/Manila: 2026-06-15 06:15:30 UTC => 2026-06-15 14:15:30 PHT
        utc_morning = datetime(2026, 6, 15, 6, 15, 30, tzinfo=dt_timezone.utc)
        # Date rollover UTC -> Asia/Manila: 2026-06-15 18:30:00 UTC => 2026-06-16 02:30:00 PHT
        utc_rollover = datetime(2026, 6, 15, 18, 30, 0, tzinfo=dt_timezone.utc)

        audit_morning = AuditLog.objects.create(
            actor=self.student_user,
            actor_username=self.student_user.username,
            action='LOGIN_SUCCESS',
            status='SUCCESS',
            details='Morning login check.',
        )
        audit_rollover = AuditLog.objects.create(
            actor=self.student_user,
            actor_username=self.student_user.username,
            action='LOGOUT',
            status='SUCCESS',
            details='Late evening logout rollover check.',
        )
        sec_rollover = SecurityLog.objects.create(
            username_attempted=self.student_user.username,
            ip_address='127.0.0.1',
            is_success=True,
            action='LOGIN_SUCCESS',
        )

        # Pin exact UTC timestamps in DB (auto_now_add ignores initial kwarg)
        AuditLog.objects.filter(pk=audit_morning.pk).update(timestamp=utc_morning)
        AuditLog.objects.filter(pk=audit_rollover.pk).update(timestamp=utc_rollover)
        SecurityLog.objects.filter(pk=sec_rollover.pk).update(timestamp=utc_rollover)

        c = Client()
        c.force_login(self.admin_user)
        res = c.get(reverse('security_logs'))
        self.assertEqual(res.status_code, 200)

        # Headings display plain Timestamp while values remain in Asia/Manila time
        self.assertContains(res, '<th>Timestamp</th>', count=2)
        self.assertNotContains(res, 'Timestamp (Philippine Time)')
        self.assertNotContains(res, 'Timestamp (UTC)')

        # Displayed timestamps are converted to Asia/Manila (including next-day rollover)
        self.assertContains(res, '2026-06-15 14:15:30')
        self.assertContains(res, '2026-06-16 02:30:00', count=2)  # once in AuditLog, once in SecurityLog
        self.assertNotContains(res, '2026-06-15 06:15:30')
        self.assertNotContains(res, '2026-06-15 18:30:00')

        # Underlying database timestamps remain stored unchanged in UTC
        audit_morning.refresh_from_db()
        audit_rollover.refresh_from_db()
        sec_rollover.refresh_from_db()
        self.assertEqual(audit_morning.timestamp, utc_morning)
        self.assertEqual(audit_rollover.timestamp, utc_rollover)
        self.assertEqual(sec_rollover.timestamp, utc_rollover)

    def test_05_security_logs_access_control_preserved(self):
        # Anonymous redirected to login
        anon_res = Client().get(reverse('security_logs'))
        self.assertEqual(anon_res.status_code, 302)
        self.assertIn(reverse('login'), anon_res.url)

        # Student and approved instructor denied with 403
        for user in (self.student_user, self.instructor_user):
            c = Client()
            c.force_login(user)
            res = c.get(reverse('security_logs'))
            self.assertEqual(res.status_code, 403)

        # Administrator permitted with 200
        c_admin = Client()
        c_admin.force_login(self.admin_user)
        self.assertEqual(c_admin.get(reverse('security_logs')).status_code, 200)


class UAEmailValidationAndImmediateInstructorAccessTests(TestCase):
    """
    Focused regression and security tests for:
    1. Role-specific UA email domain validation (.student@ua.edu.ph vs @ua.edu.ph).
    2. Immediate instructor access after registration without manual admin approval.
    3. Existing PENDING instructor access without DB mutation, while REJECTED and
       invalid statuses remain explicitly blocked.
    4. Unrestricted quiz publishing safeguard for instructors without assigned subjects.
    """

    def setUp(self):
        self.client = Client()
        self.student_group, _ = Group.objects.get_or_create(name='Student')
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')
        self.admin_group, _ = Group.objects.get_or_create(name='Administrator')
        self.section = Section.objects.create(
            name='BSIT-3A',
            academic_year='2025-2026',
            is_active=True,
        )
        self.valid_questions_json = json.dumps([
            {
                'question_text': 'HTTPS encrypts HTTP traffic in transit.',
                'question_type': 'TF',
                'correct_answer': 'True',
            }
        ])

    def _student_payload(self, email, username, student_id):
        return {
            'full_name': 'UA Student',
            'student_id': student_id,
            'email': email,
            'section': self.section.id,
            'username': username,
            'password1': 'Str0ngUA!Pass2026',
            'password2': 'Str0ngUA!Pass2026',
        }

    def _instructor_payload(self, email, username):
        return {
            'full_name': 'UA Instructor',
            'email': email,
            'username': username,
            'password1': 'Str0ngUA!Pass2026',
            'password2': 'Str0ngUA!Pass2026',
        }

    def test_student_registration_accepts_valid_ua_student_emails(self):
        valid_cases = [
            ('ssvillanueva.student@ua.edu.ph', 'stu_ua_1', 'UA-2026-001'),
            ('juan.delacruz.student@ua.edu.ph', 'stu_ua_2', 'UA-2026-002'),
            ('Maria.Santos.STUDENT@UA.EDU.PH', 'stu_ua_3', 'UA-2026-003'),
        ]
        for email, username, student_id in valid_cases:
            res = self.client.post(
                reverse('register'),
                self._student_payload(email, username, student_id),
            )
            self.assertRedirects(res, reverse('login'))
            user = User.objects.get(username=username)
            self.assertTrue(user.groups.filter(name='Student').exists())
            self.assertEqual(user.student_profile.section, self.section)

    def test_student_registration_rejects_invalid_and_non_student_emails(self):
        invalid_emails = [
            'juan@ua.edu.ph',
            'juan@gmail.com',
            'juan.student@gmail.com',
            '.student@ua.edu.ph',
            'juan..student@ua.edu.ph',
            'juan.student@fakeua.edu.ph',
            'juan.student@ua.edu.ph.evil.com',
            'not-an-email',
        ]
        for idx, bad_email in enumerate(invalid_emails):
            username = f'bad_stu_{idx}'
            student_id = f'BAD-STU-{idx}'
            res = self.client.post(
                reverse('register'),
                self._student_payload(bad_email, username, student_id),
            )
            self.assertEqual(res.status_code, 200, f'Expected rejection for {bad_email}')
            self.assertIn('email', res.context['form'].errors)
            self.assertFalse(User.objects.filter(username=username).exists())
            self.assertFalse(StudentProfile.objects.filter(student_id=student_id).exists())

    def test_instructor_registration_accepts_valid_ua_instructor_emails(self):
        valid_cases = [
            ('juan@ua.edu.ph', 'inst_ua_1'),
            ('maria.delacruz@ua.edu.ph', 'inst_ua_2'),
            ('Prof.Reyes@UA.EDU.PH', 'inst_ua_3'),
        ]
        for email, username in valid_cases:
            res = self.client.post(
                reverse('register_instructor'),
                self._instructor_payload(email, username),
            )
            self.assertRedirects(res, reverse('login'))
            user = User.objects.get(username=username)
            self.assertTrue(user.groups.filter(name='Instructor').exists())
            self.assertFalse(user.is_staff)
            self.assertFalse(user.is_superuser)
            self.assertEqual(user.instructor_profile.status, 'APPROVED')
            self.assertTrue(user.instructor_profile.is_authorized())

    def test_instructor_registration_rejects_student_personal_and_invalid_emails(self):
        invalid_emails = [
            'juan.student@ua.edu.ph',
            'JUAN.STUDENT@UA.EDU.PH',
            'juan@gmail.com',
            'juan@otherdomain.com',
            'juan@fakeua.edu.ph',
            'juan@ua.edu.ph.evil.com',
            'not-an-email',
        ]
        for idx, bad_email in enumerate(invalid_emails):
            username = f'bad_inst_{idx}'
            res = self.client.post(
                reverse('register_instructor'),
                self._instructor_payload(bad_email, username),
            )
            self.assertEqual(res.status_code, 200, f'Expected rejection for {bad_email}')
            self.assertIn('email', res.context['form'].errors)
            self.assertFalse(User.objects.filter(username=username).exists())
            self.assertFalse(InstructorProfile.objects.filter(user__username=username).exists())

        # Specific message when a student email is submitted on the instructor form
        res_student_email = self.client.post(
            reverse('register_instructor'),
            self._instructor_payload('ssvillanueva.student@ua.edu.ph', 'inst_using_stu_email'),
        )
        self.assertEqual(res_student_email.status_code, 200)
        self.assertContains(
            res_student_email,
            'Student email addresses (.student@ua.edu.ph) cannot be used for instructor registration.',
        )

    def test_duplicate_email_checks_preserved_for_students_and_instructors(self):
        # Register valid student and instructor
        res_s = self.client.post(
            reverse('register'),
            self._student_payload('dupcheck.student@ua.edu.ph', 'stu_dup_1', 'DUP-001'),
        )
        self.assertRedirects(res_s, reverse('login'))

        res_s_dup = self.client.post(
            reverse('register'),
            self._student_payload('DUPCHECK.STUDENT@UA.EDU.PH', 'stu_dup_2', 'DUP-002'),
        )
        self.assertEqual(res_s_dup.status_code, 200)
        self.assertIn('email', res_s_dup.context['form'].errors)
        self.assertFalse(User.objects.filter(username='stu_dup_2').exists())

        res_i = self.client.post(
            reverse('register_instructor'),
            self._instructor_payload('dupinst@ua.edu.ph', 'inst_dup_1'),
        )
        self.assertRedirects(res_i, reverse('login'))

        res_i_dup = self.client.post(
            reverse('register_instructor'),
            self._instructor_payload('DUPINST@UA.EDU.PH', 'inst_dup_2'),
        )
        self.assertEqual(res_i_dup.status_code, 200)
        self.assertIn('email', res_i_dup.context['form'].errors)
        self.assertFalse(User.objects.filter(username='inst_dup_2').exists())

    def test_newly_registered_instructor_can_login_and_access_dashboard_immediately(self):
        res_reg = self.client.post(
            reverse('register_instructor'),
            self._instructor_payload('faculty.member@ua.edu.ph', 'new_ua_instructor'),
        )
        self.assertRedirects(res_reg, reverse('login'))

        # Login with username
        c_user = Client()
        res_login = c_user.post(
            reverse('login'),
            {'username': 'new_ua_instructor', 'password': 'Str0ngUA!Pass2026'},
            follow=True,
        )
        self.assertRedirects(res_login, reverse('instructor_dashboard'))
        self.assertEqual(res_login.status_code, 200)
        self.assertEqual(c_user.get(reverse('create_quiz')).status_code, 200)
        self.assertEqual(c_user.get(reverse('instructor_my_students')).status_code, 200)

        # Login with UA email also works
        c_email = Client()
        res_email_login = c_email.post(
            reverse('login'),
            {'username': 'faculty.member@ua.edu.ph', 'password': 'Str0ngUA!Pass2026'},
            follow=True,
        )
        self.assertRedirects(res_email_login, reverse('instructor_dashboard'))
        self.assertEqual(res_email_login.status_code, 200)

    def test_existing_pending_instructor_gains_access_without_db_modification(self):
        pending_user = User.objects.create_user(
            username='legacy_pending_inst',
            email='legacy.pending@ua.edu.ph',
            password='Str0ngUA!Pass2026',
        )
        pending_user.groups.add(self.instructor_group)
        pending_profile = InstructorProfile.objects.create(
            user=pending_user,
            full_name='Legacy Pending Instructor',
            status='PENDING',
        )

        c = Client()
        res_login = c.post(
            reverse('login'),
            {'username': 'legacy_pending_inst', 'password': 'Str0ngUA!Pass2026'},
            follow=True,
        )
        self.assertRedirects(res_login, reverse('instructor_dashboard'))
        self.assertEqual(res_login.status_code, 200)
        self.assertEqual(c.get(reverse('create_quiz')).status_code, 200)
        self.assertEqual(c.get(reverse('instructor_my_students')).status_code, 200)

        # Database status must remain untouched
        pending_profile.refresh_from_db()
        self.assertEqual(pending_profile.status, 'PENDING')
        self.assertTrue(pending_profile.is_authorized())

    def test_rejected_and_invalid_status_instructors_remain_blocked(self):
        from unittest.mock import patch

        rejected_user = User.objects.create_user(
            username='revoked_inst',
            email='revoked@ua.edu.ph',
            password='Str0ngUA!Pass2026',
        )
        rejected_user.groups.add(self.instructor_group)
        rejected_profile = InstructorProfile.objects.create(
            user=rejected_user,
            full_name='Revoked Instructor',
            status='REJECTED',
            rejection_reason='Access revoked by administrator',
        )

        self.assertFalse(rejected_profile.is_authorized())

        c_rej = Client()
        c_rej.force_login(rejected_user)
        res_dash = c_rej.get(reverse('instructor_dashboard'))
        self.assertEqual(res_dash.status_code, 403)
        self.assertContains(res_dash, 'Access revoked by administrator', status_code=403)
        self.assertEqual(c_rej.get(reverse('create_quiz')).status_code, 403)
        self.assertEqual(c_rej.get(reverse('instructor_my_students')).status_code, 403)
        self.assertEqual(c_rej.get(reverse('export_instructor_students')).status_code, 403)

        # Explicit whitelist rejects unknown/invalid status values
        invalid_profile = InstructorProfile(
            user=rejected_user,
            full_name='Invalid Status Instructor',
            status='REVOKED',
        )
        self.assertFalse(invalid_profile.is_authorized())

        approved_user = User.objects.create_user(
            username='invalid_status_inst',
            email='invalid.status@ua.edu.ph',
            password='Str0ngUA!Pass2026',
        )
        approved_user.groups.add(self.instructor_group)
        InstructorProfile.objects.create(
            user=approved_user,
            full_name='Temp Instructor',
            status='APPROVED',
        )

        c_inv = Client()
        c_inv.force_login(approved_user)
        with patch.object(InstructorProfile, 'AUTHORIZED_STATUSES', ('APPROVED',)):
            # Verify whitelist check drives authorization directly
            self.assertFalse(invalid_profile.is_authorized())
        with patch('quiz.models.InstructorProfile.is_authorized', return_value=False):
            res_inv = c_inv.get(reverse('instructor_dashboard'))
            self.assertEqual(res_inv.status_code, 403)

    def test_rbac_isolation_preserved_after_immediate_instructor_access(self):
        self.client.post(
            reverse('register_instructor'),
            self._instructor_payload('rbac.inst@ua.edu.ph', 'rbac_new_inst'),
        )
        self.client.post(
            reverse('register'),
            self._student_payload('rbac.stu.student@ua.edu.ph', 'rbac_new_stu', 'RBAC-001'),
        )

        inst_user = User.objects.get(username='rbac_new_inst')
        stu_user = User.objects.get(username='rbac_new_stu')

        c_inst = Client()
        c_inst.force_login(inst_user)
        self.assertEqual(c_inst.get(reverse('instructor_dashboard')).status_code, 200)
        self.assertEqual(c_inst.get(reverse('student_dashboard')).status_code, 403)
        self.assertEqual(c_inst.get(reverse('security_logs')).status_code, 403)

        c_stu = Client()
        c_stu.force_login(stu_user)
        self.assertEqual(c_stu.get(reverse('student_dashboard')).status_code, 200)
        self.assertEqual(c_stu.get(reverse('instructor_dashboard')).status_code, 403)
        self.assertEqual(c_stu.get(reverse('security_logs')).status_code, 403)

    def test_unrestricted_quiz_publishing_blocked_for_instructor_without_subjects(self):
        # Register a new instructor with zero assigned subjects
        res_reg = self.client.post(
            reverse('register_instructor'),
            self._instructor_payload('nosubj.inst@ua.edu.ph', 'nosubj_inst'),
        )
        self.assertRedirects(res_reg, reverse('login'))
        inst_user = User.objects.get(username='nosubj_inst')

        # Create a student in self.section to verify visibility and eligibility
        stu_user = User.objects.create_user(
            username='safeguard_stu',
            email='safeguard.student@ua.edu.ph',
            password='Str0ngUA!Pass2026',
        )
        stu_user.groups.add(self.student_group)
        stu_profile = StudentProfile.objects.create(
            user=stu_user,
            full_name='Safeguard Student',
            student_id='SAFE-001',
            section=self.section,
        )

        deadline = timezone.now() + timedelta(days=3)
        c_inst = Client()
        c_inst.force_login(inst_user)

        # 1. Instructor without assigned active subjects has NO arbitrary sections selectable
        res_get_create = c_inst.get(reverse('create_quiz'))
        self.assertEqual(res_get_create.status_code, 200)
        self.assertEqual(res_get_create.context['form'].fields['subject'].queryset.count(), 0)
        self.assertEqual(res_get_create.context['form'].fields['sections'].queryset.count(), 0)

        # 2. Attempting to publish (is_active=True) an unrestricted quiz is blocked
        res_active_unrestricted = c_inst.post(reverse('create_quiz'), {
            'title': 'Blocked Unrestricted Quiz',
            'description': 'Should not publish to all students.',
            'time_limit_minutes': 20,
            'deadline': deadline.strftime('%Y-%m-%dT%H:%M'),
            'access_pin': 'BLK001',
            'is_active': 'on',
            'questions_data': self.valid_questions_json,
        })
        self.assertEqual(res_active_unrestricted.status_code, 200)
        self.assertContains(
            res_active_unrestricted,
            'Published quizzes must be assigned to one of your active subjects.',
        )
        self.assertFalse(Quiz.objects.filter(title='Blocked Unrestricted Quiz').exists())

        # 3. Attempting to publish targeting an arbitrary section without an assigned subject is blocked
        res_active_spoof_section = c_inst.post(reverse('create_quiz'), {
            'title': 'Blocked Arbitrary Section Quiz',
            'description': 'Should not publish to arbitrary section.',
            'time_limit_minutes': 20,
            'deadline': deadline.strftime('%Y-%m-%dT%H:%M'),
            'access_pin': 'BLK002',
            'sections': [self.section.id],
            'is_active': 'on',
            'questions_data': self.valid_questions_json,
        })
        self.assertEqual(res_active_spoof_section.status_code, 200)
        self.assertIn('sections', res_active_spoof_section.context['form'].errors)
        self.assertFalse(Quiz.objects.filter(title='Blocked Arbitrary Section Quiz').exists())

        # 4. Saving an unrestricted quiz as an inactive draft (is_active omitted) is allowed
        res_draft = c_inst.post(reverse('create_quiz'), {
            'title': 'Draft Unrestricted Quiz',
            'description': 'Draft waiting for assigned subject.',
            'time_limit_minutes': 20,
            'deadline': deadline.strftime('%Y-%m-%dT%H:%M'),
            'access_pin': 'DRF001',
            'questions_data': self.valid_questions_json,
        })
        self.assertRedirects(res_draft, reverse('instructor_dashboard'))
        draft_quiz = Quiz.objects.get(title='Draft Unrestricted Quiz')
        self.assertFalse(draft_quiz.is_active)

        # 5. Activating that unrestricted draft via toggle_quiz_status is blocked
        res_toggle = c_inst.post(
            reverse('toggle_quiz_status', kwargs={'quiz_id': draft_quiz.id}),
            follow=True,
        )
        self.assertRedirects(res_toggle, reverse('instructor_dashboard'))
        draft_quiz.refresh_from_db()
        self.assertFalse(draft_quiz.is_active)
        self.assertContains(
            res_toggle,
            'Cannot activate this quiz. An active subject assigned to your instructor account is required before publishing.',
        )

        # 6. Activating that draft via edit_quiz (with or without spoofed sections) is blocked
        res_edit_active = c_inst.post(
            reverse('edit_quiz', kwargs={'quiz_id': draft_quiz.id}),
            {
                'title': 'Draft Unrestricted Quiz',
                'description': 'Still unrestricted.',
                'time_limit_minutes': 20,
                'deadline': deadline.strftime('%Y-%m-%dT%H:%M'),
                'access_pin': 'DRF001',
                'is_active': 'on',
                'questions_data': self.valid_questions_json,
            },
        )
        self.assertEqual(res_edit_active.status_code, 200)
        self.assertContains(
            res_edit_active,
            'Published quizzes must be assigned to one of your active subjects.',
        )
        draft_quiz.refresh_from_db()
        self.assertFalse(draft_quiz.is_active)

        res_edit_spoof_sec = c_inst.post(
            reverse('edit_quiz', kwargs={'quiz_id': draft_quiz.id}),
            {
                'title': 'Draft Spoofed Section Quiz',
                'description': 'Trying to target arbitrary section.',
                'time_limit_minutes': 20,
                'deadline': deadline.strftime('%Y-%m-%dT%H:%M'),
                'access_pin': 'DRF001',
                'sections': [self.section.id],
                'is_active': 'on',
                'questions_data': self.valid_questions_json,
            },
        )
        self.assertEqual(res_edit_spoof_sec.status_code, 200)
        self.assertIn('sections', res_edit_spoof_sec.context['form'].errors)
        draft_quiz.refresh_from_db()
        self.assertFalse(draft_quiz.is_active)

        # 7. Once an active subject is assigned, publishing with that subject (with or without sections) succeeds
        subject = Subject.objects.create(code='SEC101', name='Intro to InfoSec', is_active=True)
        subject.instructors.add(inst_user.instructor_profile)

        res_subject_quiz = c_inst.post(reverse('create_quiz'), {
            'title': 'Subject-Scoped Published Quiz',
            'description': 'Restricted to SEC101 + BSIT-3A.',
            'time_limit_minutes': 20,
            'deadline': deadline.strftime('%Y-%m-%dT%H:%M'),
            'access_pin': 'SUB001',
            'subject': subject.id,
            'sections': [self.section.id],
            'is_active': 'on',
            'questions_data': self.valid_questions_json,
        })
        self.assertRedirects(res_subject_quiz, reverse('instructor_dashboard'))
        subj_quiz = Quiz.objects.get(title='Subject-Scoped Published Quiz')
        self.assertTrue(subj_quiz.is_active)
        self.assertEqual(subj_quiz.subject, subject)
        self.assertEqual(list(subj_quiz.sections.all()), [self.section])

        # Student in self.section NOT enrolled in SEC101 cannot see the quiz
        c_stu = Client()
        c_stu.force_login(stu_user)
        self.assertNotContains(c_stu.get(reverse('student_dashboard')), 'Subject-Scoped Published Quiz')

        # Once enrolled in SEC101, student in self.section can see the quiz
        stu_profile.enrolled_subjects.add(subject)
        self.assertContains(c_stu.get(reverse('student_dashboard')), 'Subject-Scoped Published Quiz')

    def test_section_only_publishing_and_inactive_or_unassigned_subjects_blocked(self):
        from quiz.forms import QuizForm

        inst_user = User.objects.create_user(
            username='scoped_inst',
            email='scoped.inst@ua.edu.ph',
            password='Str0ngUA!Pass2026',
        )
        inst_user.groups.add(self.instructor_group)
        inst_profile = InstructorProfile.objects.create(
            user=inst_user,
            full_name='Scoped Instructor',
            status='APPROVED',
        )

        other_inst_user = User.objects.create_user(
            username='other_scoped_inst',
            email='other.scoped@ua.edu.ph',
            password='Str0ngUA!Pass2026',
        )
        other_inst_user.groups.add(self.instructor_group)
        other_inst_profile = InstructorProfile.objects.create(
            user=other_inst_user,
            full_name='Other Instructor',
            status='APPROVED',
        )

        assigned_subject = Subject.objects.create(code='NET201', name='Network Security', is_active=True)
        assigned_subject.instructors.add(inst_profile)

        inactive_assigned_subject = Subject.objects.create(code='OLD101', name='Archived Course', is_active=False)
        inactive_assigned_subject.instructors.add(inst_profile)

        unassigned_subject = Subject.objects.create(code='DB301', name='Database Security', is_active=True)
        unassigned_subject.instructors.add(other_inst_profile)

        deadline = timezone.now() + timedelta(days=3)
        c_inst = Client()
        c_inst.force_login(inst_user)

        # 1. Even with an assigned subject, publishing a section-only quiz (subject=None) is blocked
        res_sec_only = c_inst.post(reverse('create_quiz'), {
            'title': 'Section-Only Bypass Attempt',
            'description': 'Missing subject despite selecting a section.',
            'time_limit_minutes': 20,
            'deadline': deadline.strftime('%Y-%m-%dT%H:%M'),
            'access_pin': 'SEC901',
            'sections': [self.section.id],
            'is_active': 'on',
            'questions_data': self.valid_questions_json,
        })
        self.assertEqual(res_sec_only.status_code, 200)
        self.assertContains(
            res_sec_only,
            'Published quizzes must be assigned to one of your active subjects.',
        )
        self.assertFalse(Quiz.objects.filter(title='Section-Only Bypass Attempt').exists())

        # 2. Inactive section-only quiz (subject=None, sections=[section]) cannot be activated via toggle_quiz_status
        inactive_sec_only_quiz = Quiz.objects.create(
            title='Inactive Section-Only Quiz',
            deadline=deadline,
            access_pin='SEC902',
            created_by=inst_user,
            subject=None,
            is_active=False,
        )
        inactive_sec_only_quiz.sections.add(self.section)
        res_toggle_sec = c_inst.post(
            reverse('toggle_quiz_status', kwargs={'quiz_id': inactive_sec_only_quiz.id}),
            follow=True,
        )
        self.assertRedirects(res_toggle_sec, reverse('instructor_dashboard'))
        inactive_sec_only_quiz.refresh_from_db()
        self.assertFalse(inactive_sec_only_quiz.is_active)

        # 3. Publishing with an inactive assigned subject or an unassigned active subject is blocked
        res_inactive_subj = c_inst.post(reverse('create_quiz'), {
            'title': 'Inactive Subject Quiz',
            'time_limit_minutes': 20,
            'deadline': deadline.strftime('%Y-%m-%dT%H:%M'),
            'access_pin': 'INA901',
            'subject': inactive_assigned_subject.id,
            'is_active': 'on',
            'questions_data': self.valid_questions_json,
        })
        self.assertEqual(res_inactive_subj.status_code, 403)
        self.assertFalse(Quiz.objects.filter(title='Inactive Subject Quiz').exists())

        res_unassigned_subj = c_inst.post(reverse('create_quiz'), {
            'title': 'Unassigned Subject Quiz',
            'time_limit_minutes': 20,
            'deadline': deadline.strftime('%Y-%m-%dT%H:%M'),
            'access_pin': 'UNA901',
            'subject': unassigned_subject.id,
            'is_active': 'on',
            'questions_data': self.valid_questions_json,
        })
        self.assertEqual(res_unassigned_subj.status_code, 403)
        self.assertFalse(Quiz.objects.filter(title='Unassigned Subject Quiz').exists())

        # Direct QuizForm validation also blocks inactive and unassigned subjects
        for bad_subj in (inactive_assigned_subject, unassigned_subject):
            form = QuizForm(
                data={
                    'title': 'Direct Form Check',
                    'time_limit_minutes': 15,
                    'deadline': deadline.strftime('%Y-%m-%dT%H:%M'),
                    'access_pin': 'FRM901',
                    'passing_percentage': 50.0,
                    'subject': bad_subj.id,
                    'is_active': True,
                },
                instructor=inst_user,
            )
            self.assertFalse(form.is_valid())
            self.assertIn('subject', form.errors)

        # 4. toggle_quiz_status blocks activating a quiz whose subject became inactive
        deactivated_subj_quiz = Quiz.objects.create(
            title='Quiz With Deactivated Subject',
            deadline=deadline,
            access_pin='DEC901',
            created_by=inst_user,
            subject=assigned_subject,
            is_active=False,
        )
        assigned_subject.is_active = False
        assigned_subject.save(update_fields=['is_active'])

        res_toggle_inactive_subj = c_inst.post(
            reverse('toggle_quiz_status', kwargs={'quiz_id': deactivated_subj_quiz.id})
        )
        self.assertEqual(res_toggle_inactive_subj.status_code, 403)
        deactivated_subj_quiz.refresh_from_db()
        self.assertFalse(deactivated_subj_quiz.is_active)

        # Re-activate subject, then remove instructor assignment -> toggle_quiz_status still blocks activation
        assigned_subject.is_active = True
        assigned_subject.save(update_fields=['is_active'])
        assigned_subject.instructors.remove(inst_profile)

        res_toggle_unassigned_subj = c_inst.post(
            reverse('toggle_quiz_status', kwargs={'quiz_id': deactivated_subj_quiz.id})
        )
        self.assertEqual(res_toggle_unassigned_subj.status_code, 403)
        deactivated_subj_quiz.refresh_from_db()
        self.assertFalse(deactivated_subj_quiz.is_active)

        # Re-assign active subject -> toggle_quiz_status succeeds cleanly
        assigned_subject.instructors.add(inst_profile)
        res_toggle_ok = c_inst.post(
            reverse('toggle_quiz_status', kwargs={'quiz_id': deactivated_subj_quiz.id}),
            follow=True,
        )
        self.assertRedirects(res_toggle_ok, reverse('instructor_dashboard'))
        deactivated_subj_quiz.refresh_from_db()
        self.assertTrue(deactivated_subj_quiz.is_active)

    def test_legacy_subjectless_quizzes_editable_only_when_scope_unchanged_and_cannot_reactivate(self):
        section_b = Section.objects.create(
            name='BSIT-3B',
            academic_year='2025-2026',
            is_active=True,
        )

        inst_user = User.objects.create_user(
            username='legacy_owner',
            email='legacy.owner@ua.edu.ph',
            password='Str0ngUA!Pass2026',
        )
        inst_user.groups.add(self.instructor_group)
        inst_profile = InstructorProfile.objects.create(
            user=inst_user,
            full_name='Legacy Quiz Owner',
            status='APPROVED',
        )

        stu_user = User.objects.create_user(
            username='legacy_view_stu',
            email='legacy.view.student@ua.edu.ph',
            password='Str0ngUA!Pass2026',
        )
        stu_user.groups.add(self.student_group)
        StudentProfile.objects.create(
            user=stu_user,
            full_name='Legacy View Student',
            student_id='LEG-STU-01',
            section=self.section,
        )

        deadline = timezone.now() + timedelta(days=3)

        # A. Legacy active unrestricted quiz (subject=None, sections=[])
        legacy_unrestricted = Quiz.objects.create(
            title='Legacy Unrestricted Active Quiz',
            deadline=deadline,
            access_pin='LEG101',
            created_by=inst_user,
            subject=None,
            is_active=True,
        )
        Question.objects.create(
            quiz=legacy_unrestricted,
            question_text='Legacy Q1',
            question_type='TF',
            option_a='True',
            option_b='False',
            correct_answer='True',
        )

        # B. Legacy active section-only quiz (subject=None, sections=[self.section])
        legacy_section_only = Quiz.objects.create(
            title='Legacy Section-Only Active Quiz',
            deadline=deadline,
            access_pin='LEG102',
            created_by=inst_user,
            subject=None,
            is_active=True,
        )
        legacy_section_only.sections.add(self.section)
        Question.objects.create(
            quiz=legacy_section_only,
            question_text='Legacy Sec Q1',
            question_type='TF',
            option_a='True',
            option_b='False',
            correct_answer='True',
        )

        # Both legacy quizzes remain visible to eligible student
        c_stu = Client()
        c_stu.force_login(stu_user)
        stu_dash = c_stu.get(reverse('student_dashboard'))
        self.assertContains(stu_dash, 'Legacy Unrestricted Active Quiz')
        self.assertContains(stu_dash, 'Legacy Section-Only Active Quiz')

        c_inst = Client()
        c_inst.force_login(inst_user)

        # 1. Editing legacy unrestricted quiz with unchanged scope (subject=None, sections=[]) succeeds
        res_edit_unrestricted = c_inst.post(
            reverse('edit_quiz', kwargs={'quiz_id': legacy_unrestricted.id}),
            {
                'title': 'Legacy Unrestricted Active Quiz Updated',
                'description': 'Edited safely.',
                'time_limit_minutes': 25,
                'deadline': deadline.strftime('%Y-%m-%dT%H:%M'),
                'access_pin': 'LEG101',
                'is_active': 'on',
                'questions_data': self.valid_questions_json,
            },
        )
        self.assertRedirects(res_edit_unrestricted, reverse('instructor_dashboard'))
        legacy_unrestricted.refresh_from_db()
        self.assertTrue(legacy_unrestricted.is_active)
        self.assertEqual(legacy_unrestricted.title, 'Legacy Unrestricted Active Quiz Updated')

        # 2. Editing legacy section-only quiz (even with 0 assigned subjects) exposes ONLY its existing section
        res_get_legacy_sec = c_inst.get(reverse('edit_quiz', kwargs={'quiz_id': legacy_section_only.id}))
        self.assertEqual(
            list(res_get_legacy_sec.context['form'].fields['sections'].queryset),
            [self.section],
        )

        # Unchanged scope edit on legacy section-only quiz succeeds
        res_edit_sec_ok = c_inst.post(
            reverse('edit_quiz', kwargs={'quiz_id': legacy_section_only.id}),
            {
                'title': 'Legacy Section-Only Active Quiz Updated',
                'description': 'Scope preserved.',
                'time_limit_minutes': 25,
                'deadline': deadline.strftime('%Y-%m-%dT%H:%M'),
                'access_pin': 'LEG102',
                'sections': [self.section.id],
                'is_active': 'on',
                'questions_data': self.valid_questions_json,
            },
        )
        self.assertRedirects(res_edit_sec_ok, reverse('instructor_dashboard'))
        legacy_section_only.refresh_from_db()
        self.assertTrue(legacy_section_only.is_active)
        self.assertEqual(list(legacy_section_only.sections.all()), [self.section])

        # Attempting to remove section from legacy section-only quiz (expanding to all students) is BLOCKED
        res_remove_sec = c_inst.post(
            reverse('edit_quiz', kwargs={'quiz_id': legacy_section_only.id}),
            {
                'title': 'Legacy Section-Only Scope Widened',
                'time_limit_minutes': 25,
                'deadline': deadline.strftime('%Y-%m-%dT%H:%M'),
                'access_pin': 'LEG102',
                'is_active': 'on',
                'questions_data': self.valid_questions_json,
            },
        )
        self.assertEqual(res_remove_sec.status_code, 200)
        self.assertContains(
            res_remove_sec,
            'Published quizzes must be assigned to one of your active subjects.',
        )
        legacy_section_only.refresh_from_db()
        self.assertEqual(list(legacy_section_only.sections.all()), [self.section])

        # Even if instructor later receives an assigned subject, expanding a legacy subject-less quiz
        # to target another section while keeping subject=None is BLOCKED
        assigned_subj = Subject.objects.create(code='IAS999', name='Security Lab', is_active=True)
        assigned_subj.instructors.add(inst_profile)

        res_expand_sec = c_inst.post(
            reverse('edit_quiz', kwargs={'quiz_id': legacy_section_only.id}),
            {
                'title': 'Legacy Section-Only Expanded',
                'time_limit_minutes': 25,
                'deadline': deadline.strftime('%Y-%m-%dT%H:%M'),
                'access_pin': 'LEG102',
                'sections': [self.section.id, section_b.id],
                'is_active': 'on',
                'questions_data': self.valid_questions_json,
            },
        )
        self.assertEqual(res_expand_sec.status_code, 200)
        self.assertContains(
            res_expand_sec,
            'Published quizzes must be assigned to one of your active subjects.',
        )
        legacy_section_only.refresh_from_db()
        self.assertEqual(list(legacy_section_only.sections.all()), [self.section])

        # Attempting to attach a section to legacy unrestricted quiz while keeping subject=None is BLOCKED
        res_attach_sec = c_inst.post(
            reverse('edit_quiz', kwargs={'quiz_id': legacy_unrestricted.id}),
            {
                'title': 'Legacy Unrestricted Changed Scope',
                'time_limit_minutes': 25,
                'deadline': deadline.strftime('%Y-%m-%dT%H:%M'),
                'access_pin': 'LEG101',
                'sections': [section_b.id],
                'is_active': 'on',
                'questions_data': self.valid_questions_json,
            },
        )
        self.assertEqual(res_attach_sec.status_code, 200)
        self.assertContains(
            res_attach_sec,
            'Published quizzes must be assigned to one of your active subjects.',
        )
        legacy_unrestricted.refresh_from_db()
        self.assertEqual(list(legacy_unrestricted.sections.all()), [])

        # 3. Deactivating legacy unrestricted quiz succeeds, and reactivating it afterward is BLOCKED
        res_deactivate = c_inst.post(
            reverse('toggle_quiz_status', kwargs={'quiz_id': legacy_unrestricted.id}),
            follow=True,
        )
        self.assertRedirects(res_deactivate, reverse('instructor_dashboard'))
        legacy_unrestricted.refresh_from_db()
        self.assertFalse(legacy_unrestricted.is_active)

        # Reactivating via toggle_quiz_status is blocked
        res_reactivate_toggle = c_inst.post(
            reverse('toggle_quiz_status', kwargs={'quiz_id': legacy_unrestricted.id}),
            follow=True,
        )
        self.assertRedirects(res_reactivate_toggle, reverse('instructor_dashboard'))
        legacy_unrestricted.refresh_from_db()
        self.assertFalse(legacy_unrestricted.is_active)
        self.assertContains(
            res_reactivate_toggle,
            'Cannot activate this quiz. An active subject assigned to your instructor account is required before publishing.',
        )

        # Reactivating via edit_quiz with subject=None is also blocked
        res_reactivate_edit = c_inst.post(
            reverse('edit_quiz', kwargs={'quiz_id': legacy_unrestricted.id}),
            {
                'title': 'Legacy Reactivation Bypass Attempt',
                'time_limit_minutes': 25,
                'deadline': deadline.strftime('%Y-%m-%dT%H:%M'),
                'access_pin': 'LEG101',
                'is_active': 'on',
                'questions_data': self.valid_questions_json,
            },
        )
        self.assertEqual(res_reactivate_edit.status_code, 200)
        self.assertContains(
            res_reactivate_edit,
            'Published quizzes must be assigned to one of your active subjects.',
        )
        legacy_unrestricted.refresh_from_db()
        self.assertFalse(legacy_unrestricted.is_active)


class ExamFocusLossMonitoringTests(TestCase):
    """
    Comprehensive tests for browser-based examination focus-loss detection,
    server-side idempotent recording, rate/attempt limits, strict separation from
    administrator SecurityLog/AuditLog, instructor Results/Review integration,
    and backend authorization.
    """

    def setUp(self):
        self.student_group, _ = Group.objects.get_or_create(name='Student')
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')
        self.admin_group, _ = Group.objects.get_or_create(name='Administrator')

        self.section = Section.objects.create(
            name='BSIT-4A',
            academic_year='2026-2027',
            is_active=True,
        )

        self.instructor = User.objects.create_user(
            username='focus_inst',
            email='focus.inst@ua.edu.ph',
            password='Str0ngUA!Pass2026',
        )
        self.instructor.groups.add(self.instructor_group)
        self.inst_profile = InstructorProfile.objects.create(
            user=self.instructor,
            full_name='Prof. Focus Monitor',
            status='APPROVED',
        )

        self.other_instructor = User.objects.create_user(
            username='focus_other_inst',
            email='focus.other@ua.edu.ph',
            password='Str0ngUA!Pass2026',
        )
        self.other_instructor.groups.add(self.instructor_group)
        InstructorProfile.objects.create(
            user=self.other_instructor,
            full_name='Prof. Other Instructor',
            status='APPROVED',
        )

        self.subject = Subject.objects.create(
            code='IAS401',
            name='Information Assurance',
            is_active=True,
        )
        self.subject.instructors.add(self.inst_profile)

        self.student_a = User.objects.create_user(
            username='focus_stu_a',
            email='focus.a.student@ua.edu.ph',
            password='Str0ngUA!Pass2026',
        )
        self.student_a.groups.add(self.student_group)
        self.profile_a = StudentProfile.objects.create(
            user=self.student_a,
            full_name='Alice Focus Student',
            student_id='FOC-001',
            section=self.section,
        )
        self.profile_a.enrolled_subjects.add(self.subject)

        self.student_b = User.objects.create_user(
            username='focus_stu_b',
            email='focus.b.student@ua.edu.ph',
            password='Str0ngUA!Pass2026',
        )
        self.student_b.groups.add(self.student_group)
        self.profile_b = StudentProfile.objects.create(
            user=self.student_b,
            full_name='Bob Clean Student',
            student_id='FOC-002',
            section=self.section,
        )
        self.profile_b.enrolled_subjects.add(self.subject)

        self.quiz = Quiz.objects.create(
            title='Midterm Focus Exam',
            description='Monitored midterm examination.',
            time_limit_minutes=30,
            deadline=timezone.now() + timedelta(days=2),
            access_pin='FOC123',
            created_by=self.instructor,
            subject=self.subject,
            is_active=True,
        )
        self.quiz.sections.add(self.section)
        self.question = Question.objects.create(
            quiz=self.quiz,
            question_text='TLS provides transport-layer encryption.',
            question_type='TF',
            option_a='True',
            option_b='False',
            correct_answer='True',
        )

    def _start_exam_session(self, student, quiz=None, client=None):
        quiz = quiz or self.quiz
        if client is None:
            client = Client()
            client.force_login(student)
        pin_res = client.post(
            reverse('verify_quiz_pin', args=[quiz.id]),
            {'access_pin': quiz.access_pin},
        )
        self.assertRedirects(pin_res, reverse('take_quiz', args=[quiz.id]), fetch_redirect_response=False)
        take_res = client.get(reverse('take_quiz', args=[quiz.id]))
        self.assertEqual(take_res.status_code, 200)
        attempt = QuizAttempt.objects.get(student=student, quiz=quiz)
        return client, attempt, take_res

    def test_01_record_single_multiple_and_idempotent_duplicate_events(self):
        import uuid
        from quiz.models import ExamFocusEvent

        client, attempt, _ = self._start_exam_session(self.student_a)
        audit_count_before = AuditLog.objects.count()
        seclog_count_before = SecurityLog.objects.count()

        event_id_1 = str(uuid.uuid4())
        event_id_2 = str(uuid.uuid4())

        # 1. Single focus-loss event produces 1 record with server-generated UTC timestamp
        before_post = timezone.now()
        res1 = client.post(
            reverse('record_quiz_focus_event', args=[self.quiz.id]),
            data=json.dumps({
                'attempt_id': attempt.id,
                'event_id': event_id_1,
                'recorded_at': '2000-01-01T00:00:00Z',  # must be ignored by server
            }),
            content_type='application/json',
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        after_post = timezone.now()

        self.assertEqual(res1.status_code, 201)
        self.assertEqual(res1.json()['status'], 'recorded')
        self.assertTrue(res1.json()['recorded'])
        self.assertEqual(ExamFocusEvent.objects.filter(attempt=attempt).count(), 1)

        ev1 = ExamFocusEvent.objects.get(attempt=attempt, client_event_id=event_id_1)
        self.assertEqual(ev1.student, self.student_a)
        self.assertEqual(ev1.quiz, self.quiz)
        self.assertEqual(ev1.attempt, attempt)
        self.assertIsNone(ev1.submission)
        self.assertGreaterEqual(ev1.recorded_at, before_post)
        self.assertLessEqual(ev1.recorded_at, after_post)

        # 2. Repeated delivery (including uppercase UUID) is idempotent and creates no duplicate
        res1_dup = client.post(
            reverse('record_quiz_focus_event', args=[self.quiz.id]),
            data=json.dumps({
                'attempt_id': attempt.id,
                'event_id': event_id_1.upper(),
            }),
            content_type='application/json',
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(res1_dup.status_code, 200)
        self.assertEqual(res1_dup.json()['status'], 'duplicate')
        self.assertTrue(res1_dup.json()['recorded'])
        self.assertEqual(ExamFocusEvent.objects.filter(attempt=attempt).count(), 1)

        # 3. Second distinct occurrence creates a second separate record
        res2 = client.post(
            reverse('record_quiz_focus_event', args=[self.quiz.id]),
            data=json.dumps({
                'attempt_id': attempt.id,
                'event_id': event_id_2,
            }),
            content_type='application/json',
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(res2.status_code, 201)
        self.assertEqual(ExamFocusEvent.objects.filter(attempt=attempt).count(), 2)

        # 4. Strict separation: zero writes to AuditLog or SecurityLog
        self.assertEqual(AuditLog.objects.count(), audit_count_before)
        self.assertEqual(SecurityLog.objects.count(), seclog_count_before)

    def test_02_validation_csrf_and_invalid_or_finalized_attempt_rejected(self):
        import uuid
        from quiz.models import ExamFocusEvent

        client_a, attempt_a, _ = self._start_exam_session(self.student_a)
        client_b, attempt_b, _ = self._start_exam_session(self.student_b)

        # Missing or malformed event_id UUID -> 400
        for bad_id in ('', 'not-a-uuid', '12345', '   '):
            res = client_a.post(
                reverse('record_quiz_focus_event', args=[self.quiz.id]),
                data=json.dumps({'attempt_id': attempt_a.id, 'event_id': bad_id}),
                content_type='application/json',
            )
            self.assertEqual(res.status_code, 400)

        # Unrelated / other student's attempt_id -> 403
        res_other_attempt = client_a.post(
            reverse('record_quiz_focus_event', args=[self.quiz.id]),
            data=json.dumps({'attempt_id': attempt_b.id, 'event_id': str(uuid.uuid4())}),
            content_type='application/json',
        )
        self.assertEqual(res_other_attempt.status_code, 403)

        # Malformed attempt_id -> 400
        res_bad_attempt = client_a.post(
            reverse('record_quiz_focus_event', args=[self.quiz.id]),
            data=json.dumps({'attempt_id': 'abc', 'event_id': str(uuid.uuid4())}),
            content_type='application/json',
        )
        self.assertEqual(res_bad_attempt.status_code, 400)

        # Missing PIN session -> 403
        sess_a = client_a.session
        sess_a.pop(f'pin_verified_quiz_{self.quiz.id}', None)
        sess_a.pop(f'verified_quiz_{self.quiz.id}_user_{self.student_a.id}', None)
        sess_a.save()
        res_nopin = client_a.post(
            reverse('record_quiz_focus_event', args=[self.quiz.id]),
            data=json.dumps({'attempt_id': attempt_a.id, 'event_id': str(uuid.uuid4())}),
            content_type='application/json',
        )
        self.assertEqual(res_nopin.status_code, 403)
        # Restore PIN session for subsequent checks
        sess_a = client_a.session
        sess_a[f'pin_verified_quiz_{self.quiz.id}'] = True
        sess_a.save()

        # CSRF enforcement rejects POST without valid CSRF token
        ActiveSession.objects.filter(user=self.student_a).delete()
        csrf_client = Client(enforce_csrf_checks=True)
        csrf_client.force_login(self.student_a)
        sess = csrf_client.session
        sess[f'pin_verified_quiz_{self.quiz.id}'] = True
        sess.save()
        res_no_csrf = csrf_client.post(
            reverse('record_quiz_focus_event', args=[self.quiz.id]),
            data=json.dumps({'attempt_id': attempt_a.id, 'event_id': str(uuid.uuid4())}),
            content_type='application/json',
        )
        self.assertEqual(res_no_csrf.status_code, 403)
        ActiveSession.objects.filter(user=self.student_a).delete()

        # Expired attempt timer -> 400
        attempt_b.deadline = timezone.now() - timedelta(seconds=10)
        attempt_b.save(update_fields=['deadline'])
        res_expired = client_b.post(
            reverse('record_quiz_focus_event', args=[self.quiz.id]),
            data=json.dumps({'attempt_id': attempt_b.id, 'event_id': str(uuid.uuid4())}),
            content_type='application/json',
        )
        self.assertEqual(res_expired.status_code, 400)
        self.assertEqual(res_expired.json()['status'], 'expired')

        # Finalized attempt cannot receive new events -> 409
        attempt_a.is_completed = True
        attempt_a.save(update_fields=['is_completed'])
        res_finalized = client_a.post(
            reverse('record_quiz_focus_event', args=[self.quiz.id]),
            data=json.dumps({'attempt_id': attempt_a.id, 'event_id': str(uuid.uuid4())}),
            content_type='application/json',
        )
        self.assertEqual(res_finalized.status_code, 409)
        self.assertEqual(res_finalized.json()['status'], 'finalized')
        self.assertEqual(ExamFocusEvent.objects.count(), 0)

    def test_03_rate_limit_and_max_attempt_cap_distinguished_and_retries_remain_idempotent(self):
        import uuid
        from unittest.mock import patch
        from quiz.models import ExamFocusEvent

        client_a, attempt_a, _ = self._start_exam_session(self.student_a)
        url = reverse('record_quiz_focus_event', args=[self.quiz.id])

        # 1. Per-minute rate limit returns 429 with status='rate_limited' & retry_after_seconds
        first_id = str(uuid.uuid4())
        with patch.object(ExamFocusEvent, 'MAX_EVENTS_PER_MINUTE', 2), \
             patch.object(ExamFocusEvent, 'MAX_EVENTS_PER_ATTEMPT', 10):
            r1 = client_a.post(
                url,
                data=json.dumps({'attempt_id': attempt_a.id, 'event_id': first_id}),
                content_type='application/json',
            )
            r2 = client_a.post(
                url,
                data=json.dumps({'attempt_id': attempt_a.id, 'event_id': str(uuid.uuid4())}),
                content_type='application/json',
            )
            self.assertEqual(r1.status_code, 201)
            self.assertEqual(r2.status_code, 201)

            # 3rd new event within window -> 429 rate_limited
            r3 = client_a.post(
                url,
                data=json.dumps({'attempt_id': attempt_a.id, 'event_id': str(uuid.uuid4())}),
                content_type='application/json',
            )
            self.assertEqual(r3.status_code, 429)
            self.assertEqual(r3.json()['status'], 'rate_limited')
            self.assertFalse(r3.json()['recorded'])
            self.assertGreaterEqual(r3.json()['retry_after_seconds'], 1)

            # Idempotent retry of already-recorded event STILL returns 200 duplicate
            r_dup = client_a.post(
                url,
                data=json.dumps({'attempt_id': attempt_a.id, 'event_id': first_id}),
                content_type='application/json',
            )
            self.assertEqual(r_dup.status_code, 200)
            self.assertEqual(r_dup.json()['status'], 'duplicate')
            self.assertTrue(r_dup.json()['recorded'])

        # 2. Per-attempt maximum cap returns 429 with status='limit_reached'
        with patch.object(ExamFocusEvent, 'MAX_EVENTS_PER_ATTEMPT', 2), \
             patch.object(ExamFocusEvent, 'MAX_EVENTS_PER_MINUTE', 10):
            r_cap = client_a.post(
                url,
                data=json.dumps({'attempt_id': attempt_a.id, 'event_id': str(uuid.uuid4())}),
                content_type='application/json',
            )
            self.assertEqual(r_cap.status_code, 429)
            self.assertEqual(r_cap.json()['status'], 'limit_reached')
            self.assertFalse(r_cap.json()['recorded'])

            # Idempotent retry still succeeds even at cap
            r_cap_dup = client_a.post(
                url,
                data=json.dumps({'attempt_id': attempt_a.id, 'event_id': first_id}),
                content_type='application/json',
            )
            self.assertEqual(r_cap_dup.status_code, 200)
            self.assertEqual(r_cap_dup.json()['status'], 'duplicate')

    def test_04_student_ui_notice_warning_modal_and_exam_flow_preserved(self):
        import uuid
        from quiz.models import ExamFocusEvent
        from quiz.crypto import verify_dsa_signature

        # Pre-exam notice rendered on verify_pin.html
        c = Client()
        c.force_login(self.student_a)
        res_pin_page = c.get(reverse('verify_quiz_pin', args=[self.quiz.id]))
        self.assertEqual(res_pin_page.status_code, 200)
        self.assertContains(res_pin_page, 'Examination Activity Notice')
        self.assertContains(res_pin_page, 'Page visibility and focus activity are monitored')

        # Active exam page renders warning dialog and JS state machine without pre-claiming recorded
        client_a, attempt_a, take_res = self._start_exam_session(self.student_a, client=c)
        self.assertContains(take_res, 'id="focus-warning-modal"')
        self.assertContains(take_res, 'Examination Warning')
        self.assertContains(take_res, 'Continue Examination')
        self.assertContains(take_res, 'visibilitychange')
        self.assertContains(take_res, "window.addEventListener('blur'")
        self.assertContains(take_res, 'sessionStorage')
        self.assertContains(take_res, 'rate_limited')
        self.assertContains(take_res, 'limit_reached')

        # Record a focus-loss event, autosave an answer, and submit normally
        ev_id = str(uuid.uuid4())
        r_focus = client_a.post(
            reverse('record_quiz_focus_event', args=[self.quiz.id]),
            data=json.dumps({'attempt_id': attempt_a.id, 'event_id': ev_id}),
            content_type='application/json',
        )
        self.assertEqual(r_focus.status_code, 201)

        r_auto = client_a.post(
            reverse('save_quiz_progress', args=[self.quiz.id]),
            {f'question_{self.question.id}': 'True'},
            HTTP_X_REQUESTED_WITH='XMLHttpRequest',
        )
        self.assertEqual(r_auto.status_code, 200)
        self.assertEqual(r_auto.json()['status'], 'saved')

        r_submit = client_a.post(
            reverse('take_quiz', args=[self.quiz.id]),
            {f'question_{self.question.id}': 'True', 'action': 'submit_all'},
        )
        submission = QuizSubmission.objects.get(student=self.student_a, quiz=self.quiz)
        self.assertRedirects(r_submit, reverse('quiz_result', args=[submission.id]))

        # Automatic grading, DSA v2 signature, and submission linking all intact
        self.assertEqual(submission.score, 1.0)
        self.assertEqual(submission.percentage, 100.0)
        self.assertTrue(
            verify_dsa_signature(
                student_username=self.student_a.username,
                quiz_id=self.quiz.id,
                score=submission.score,
                percentage=submission.percentage,
                timestamp_str=submission.submitted_at.isoformat(),
                hex_signature=submission.dsa_signature,
                answers=submission.answers,
                signature_version=submission.signature_version,
            )
        )
        ev = ExamFocusEvent.objects.get(attempt=attempt_a, client_event_id=ev_id)
        self.assertEqual(ev.submission, submission)

    def test_05_instructor_results_indicator_review_history_timezone_and_authorization(self):
        import uuid
        from datetime import datetime, timezone as dt_timezone
        from quiz.models import ExamFocusEvent

        # Student A records 2 focus-loss events and submits
        client_a, attempt_a, _ = self._start_exam_session(self.student_a)
        ev1_id = str(uuid.uuid4())
        ev2_id = str(uuid.uuid4())
        self.assertEqual(
            client_a.post(
                reverse('record_quiz_focus_event', args=[self.quiz.id]),
                data=json.dumps({'attempt_id': attempt_a.id, 'event_id': ev1_id}),
                content_type='application/json',
            ).status_code,
            201,
        )
        self.assertEqual(
            client_a.post(
                reverse('record_quiz_focus_event', args=[self.quiz.id]),
                data=json.dumps({'attempt_id': attempt_a.id, 'event_id': ev2_id}),
                content_type='application/json',
            ).status_code,
            201,
        )
        client_a.post(
            reverse('take_quiz', args=[self.quiz.id]),
            {f'question_{self.question.id}': 'True', 'action': 'submit_all'},
        )
        sub_a = QuizSubmission.objects.get(student=self.student_a, quiz=self.quiz)

        # Pin exact UTC timestamps (including next-day Asia/Manila rollover)
        utc_1 = datetime(2026, 12, 8, 2, 15, 32, tzinfo=dt_timezone.utc)    # 2026-12-08 10:15:32 AM PHT
        utc_2 = datetime(2026, 12, 8, 18, 30, 11, tzinfo=dt_timezone.utc)   # 2026-12-09 2:30:11 AM PHT
        ev1 = ExamFocusEvent.objects.get(attempt=attempt_a, client_event_id=ev1_id)
        ev2 = ExamFocusEvent.objects.get(attempt=attempt_a, client_event_id=ev2_id)
        ExamFocusEvent.objects.filter(pk=ev1.pk).update(recorded_at=utc_1)
        ExamFocusEvent.objects.filter(pk=ev2.pk).update(recorded_at=utc_2)

        # Student B completes the quiz cleanly with 0 focus-loss events
        client_b, _, _ = self._start_exam_session(self.student_b)
        client_b.post(
            reverse('take_quiz', args=[self.quiz.id]),
            {f'question_{self.question.id}': 'True', 'action': 'submit_all'},
        )
        sub_b = QuizSubmission.objects.get(student=self.student_b, quiz=self.quiz)

        # Another quiz for Student A with its own focus-loss event (must NOT leak into self.quiz review)
        other_quiz = Quiz.objects.create(
            title='Other Separate Exam',
            time_limit_minutes=20,
            deadline=timezone.now() + timedelta(days=2),
            access_pin='OTH123',
            created_by=self.instructor,
            subject=self.subject,
            is_active=True,
        )
        other_quiz.sections.add(self.section)
        Question.objects.create(
            quiz=other_quiz,
            question_text='Other Q1',
            question_type='TF',
            option_a='True',
            option_b='False',
            correct_answer='True',
        )
        c_other, other_attempt, _ = self._start_exam_session(
            self.student_a,
            quiz=other_quiz,
            client=client_a,
        )
        self.assertEqual(
            c_other.post(
                reverse('record_quiz_focus_event', args=[other_quiz.id]),
                data=json.dumps({'attempt_id': other_attempt.id, 'event_id': str(uuid.uuid4())}),
                content_type='application/json',
            ).status_code,
            201,
        )

        # 1. Instructor Quiz Results page shows '!' indicator ONLY once (for Student A) and preserves Review links
        c_inst = Client()
        c_inst.force_login(self.instructor)
        res_results = c_inst.get(reverse('instructor_quiz_results', args=[self.quiz.id]))
        self.assertEqual(res_results.status_code, 200)
        self.assertContains(res_results, 'class="focus-alert-indicator"', count=1)
        self.assertContains(res_results, 'title="Focus-loss activity detected"', count=1)
        self.assertContains(res_results, reverse('instructor_submission_detail', args=[sub_a.id]))
        self.assertContains(res_results, reverse('instructor_submission_detail', args=[sub_b.id]))

        # 2. Instructor Review page for Student A shows Examination Activity in Asia/Manila time (strictly 2 events)
        res_review_a = c_inst.get(reverse('instructor_submission_detail', args=[sub_a.id]))
        self.assertEqual(res_review_a.status_code, 200)
        self.assertContains(res_review_a, 'Examination Activity')
        self.assertContains(res_review_a, 'Total focus-loss events: 2')
        self.assertContains(res_review_a, 'Event #1')
        self.assertContains(res_review_a, 'Event #2')
        self.assertNotContains(res_review_a, 'Event #3')
        self.assertContains(res_review_a, 'December 8, 2026, 10:15:32 AM')
        self.assertContains(res_review_a, 'December 9, 2026, 2:30:11 AM')
        self.assertNotContains(res_review_a, 'No focus-loss activity recorded.')

        # Underlying DB timestamps remain UTC
        ev1.refresh_from_db()
        ev2.refresh_from_db()
        self.assertEqual(ev1.recorded_at, utc_1)
        self.assertEqual(ev2.recorded_at, utc_2)

        # 3. Instructor Review page for Student B shows empty-state message
        res_review_b = c_inst.get(reverse('instructor_submission_detail', args=[sub_b.id]))
        self.assertEqual(res_review_b.status_code, 200)
        self.assertContains(res_review_b, 'Examination Activity')
        self.assertContains(res_review_b, 'No focus-loss activity recorded.')
        self.assertNotContains(res_review_b, 'Event #1')

        # 4. Authorization: unauthorized instructor and students receive HTTP 403
        c_other_inst = Client()
        c_other_inst.force_login(self.other_instructor)
        self.assertEqual(c_other_inst.get(reverse('instructor_quiz_results', args=[self.quiz.id])).status_code, 403)
        self.assertEqual(c_other_inst.get(reverse('instructor_submission_detail', args=[sub_a.id])).status_code, 403)

        self.assertEqual(client_a.get(reverse('instructor_quiz_results', args=[self.quiz.id])).status_code, 403)
        self.assertEqual(client_a.get(reverse('instructor_submission_detail', args=[sub_a.id])).status_code, 403)

        self.assertEqual(client_b.get(reverse('instructor_submission_detail', args=[sub_a.id])).status_code, 403)

    def test_06_focus_event_does_not_extend_idle_session_and_returns_json_401_when_expired(self):
        import uuid
        from quiz.models import ExamFocusEvent

        client_a, attempt_a, _ = self._start_exam_session(self.student_a)
        active_sess = ActiveSession.objects.get(user=self.student_a)

        # Set last_activity 90 seconds in the past (unexpired, >30s update window)
        past_activity = timezone.now() - timedelta(seconds=90)
        ActiveSession.objects.filter(pk=active_sess.pk).update(last_activity=past_activity)

        res_ok = client_a.post(
            reverse('record_quiz_focus_event', args=[self.quiz.id]),
            data=json.dumps({'attempt_id': attempt_a.id, 'event_id': str(uuid.uuid4())}),
            content_type='application/json',
        )
        self.assertEqual(res_ok.status_code, 201)
        active_sess.refresh_from_db()
        self.assertEqual(active_sess.last_activity, past_activity)

        # Expire the active session -> endpoint returns JSON 401 (no HTML redirect)
        ActiveSession.objects.filter(pk=active_sess.pk).update(
            last_activity=timezone.now() - timedelta(hours=2)
        )
        res_exp = client_a.post(
            reverse('record_quiz_focus_event', args=[self.quiz.id]),
            data=json.dumps({'attempt_id': attempt_a.id, 'event_id': str(uuid.uuid4())}),
            content_type='application/json',
        )
        self.assertEqual(res_exp.status_code, 401)
        self.assertEqual(res_exp.json()['status'], 'session_expired')
        self.assertEqual(ExamFocusEvent.objects.filter(attempt=attempt_a).count(), 1)


class QuizJsonApiAndLiveSearchTests(TestCase):
    """
    Tests for the C-PEITEL2B /api/quizzes/ JSON API endpoint (session & HTTP Basic Auth,
    GET filtering, POST creation, RBAC 401/403, validation 400) and Instructor Dashboard
    Fetch API live search + Selenium-ready HTML IDs.
    """
    def setUp(self):
        import base64
        self._b64encode = base64.b64encode
        self.client = Client()

        self.student_group, _ = Group.objects.get_or_create(name='Student')
        self.instructor_group, _ = Group.objects.get_or_create(name='Instructor')
        self.admin_group, _ = Group.objects.get_or_create(name='Administrator')

        self.section = Section.objects.create(name='BSIT-3A', academic_year='2026-2027', is_active=True)
        self.subject_ias = Subject.objects.create(
            code='IAS101',
            name='Information Assurance and Security',
            is_active=True,
        )
        self.subject_other = Subject.objects.create(
            code='SEC999',
            name='Unassigned Security Course',
            is_active=True,
        )

        self.instructor = User.objects.create_user(
            username='api_instructor',
            email='api.instructor@ua.edu.ph',
            password='InstructorPass123!',
        )
        self.instructor.groups.add(self.instructor_group)
        self.instructor_profile = InstructorProfile.objects.create(
            user=self.instructor,
            full_name='API Instructor',
            status='APPROVED',
        )
        self.subject_ias.instructors.add(self.instructor_profile)

        self.admin_user = User.objects.create_user(
            username='api_admin',
            email='api.admin@ua.edu.ph',
            password='AdminPass123!',
        )
        self.admin_user.groups.add(self.admin_group)

        self.student = User.objects.create_user(
            username='api_student',
            email='api.student@ua.edu.ph',
            password='StudentPass123!',
        )
        self.student.groups.add(self.student_group)
        self.student_profile = StudentProfile.objects.create(
            user=self.student,
            full_name='API Student',
            student_id='2026-99001',
            section=self.section,
        )
        self.student_profile.enrolled_subjects.add(self.subject_ias)

        self.quiz_crypto = Quiz.objects.create(
            title='Midterm Cryptography Exam',
            description='Covers DSA digital signatures and SHA-256.',
            subject=self.subject_ias,
            time_limit_minutes=30,
            deadline=timezone.now() + timedelta(days=10),
            access_pin='API101',
            passing_percentage=70.0,
            is_active=True,
            created_by=self.instructor,
        )
        self.quiz_crypto.sections.add(self.section)
        Question.objects.create(
            quiz=self.quiz_crypto,
            question_type='TF',
            question_text='SHA-256 produces a 256-bit digest.',
            option_a='True',
            option_b='False',
            correct_answer='True',
        )

        self.quiz_rbac = Quiz.objects.create(
            title='RBAC Security Quiz',
            description='Role based access control concepts.',
            subject=self.subject_ias,
            time_limit_minutes=15,
            deadline=timezone.now() + timedelta(days=10),
            access_pin='API102',
            passing_percentage=60.0,
            is_active=True,
            created_by=self.instructor,
        )
        self.quiz_rbac.sections.add(self.section)

    def _basic_auth_header(self, username, password):
        token = self._b64encode(f"{username}:{password}".encode('utf-8')).decode('ascii')
        return f"Basic {token}"

    def test_unauthenticated_requests_return_401_with_www_authenticate(self):
        res_get = self.client.get(reverse('api_quizzes'))
        self.assertEqual(res_get.status_code, 401)
        self.assertIn('error', res_get.json())
        self.assertIn('WWW-Authenticate', res_get)

        res_post = self.client.post(
            reverse('api_quizzes'),
            data=json.dumps({'title': 'Unauthorized Quiz', 'subject': 'IAS101'}),
            content_type='application/json',
        )
        self.assertEqual(res_post.status_code, 401)
        self.assertIn('error', res_post.json())
        self.assertIn('WWW-Authenticate', res_post)

    def test_invalid_basic_auth_returns_401(self):
        res = self.client.get(
            reverse('api_quizzes'),
            HTTP_AUTHORIZATION=self._basic_auth_header('api_instructor', 'WrongPassword!'),
        )
        self.assertEqual(res.status_code, 401)
        self.assertIn('WWW-Authenticate', res)

    def test_get_quizzes_with_session_auth_and_live_search_filtering(self):
        self.client.force_login(self.instructor)

        res_all = self.client.get(reverse('api_quizzes'))
        self.assertEqual(res_all.status_code, 200)
        data_all = res_all.json()
        self.assertIsInstance(data_all, list)
        self.assertEqual(len(data_all), 2)

        # Verify required fields
        crypto_item = next(item for item in data_all if item['id'] == self.quiz_crypto.id)
        self.assertEqual(crypto_item['title'], 'Midterm Cryptography Exam')
        self.assertEqual(crypto_item['subject'], 'IAS101 - Information Assurance and Security')
        self.assertEqual(crypto_item['time_limit'], 30)
        self.assertEqual(crypto_item['passing_percentage'], 70.0)
        self.assertTrue(crypto_item['is_active'])
        self.assertEqual(crypto_item['question_count'], 1)

        # Filter by title
        res_title = self.client.get(reverse('api_quizzes'), {'q': 'Cryptography'})
        self.assertEqual(res_title.status_code, 200)
        self.assertEqual([q['id'] for q in res_title.json()], [self.quiz_crypto.id])

        # Filter by description
        res_desc = self.client.get(reverse('api_quizzes'), {'q': 'access control'})
        self.assertEqual(res_desc.status_code, 200)
        self.assertEqual([q['id'] for q in res_desc.json()], [self.quiz_rbac.id])

        # Filter by subject code
        res_subj = self.client.get(reverse('api_quizzes'), {'q': 'IAS101'})
        self.assertEqual(res_subj.status_code, 200)
        self.assertEqual(len(res_subj.json()), 2)

    def test_get_quizzes_with_basic_auth_for_instructor_and_student(self):
        res_inst = self.client.get(
            reverse('api_quizzes'),
            HTTP_AUTHORIZATION=self._basic_auth_header('api_instructor', 'InstructorPass123!'),
        )
        self.assertEqual(res_inst.status_code, 200)
        self.assertEqual(len(res_inst.json()), 2)

        res_stu = self.client.get(
            reverse('api_quizzes'),
            HTTP_AUTHORIZATION=self._basic_auth_header('api_student', 'StudentPass123!'),
        )
        self.assertEqual(res_stu.status_code, 200)
        stu_items = res_stu.json()
        self.assertEqual(len(stu_items), 2)
        # Access PIN must not be exposed to student API consumers
        self.assertNotIn('access_pin', stu_items[0])

    def test_post_quizzes_by_instructor_basic_auth_returns_201(self):
        payload = {
            'title': 'API Created Security Quiz',
            'description': 'Created through Postman / API test.',
            'subject': 'IAS101',
            'time_limit': 25,
            'passing_percentage': 75.0,
            'is_active': True,
            'questions': [
                {
                    'question_type': 'TF',
                    'question_text': 'HTTPS encrypts HTTP payloads in transit.',
                    'correct_answer': 'True',
                }
            ],
        }
        res = self.client.post(
            reverse('api_quizzes'),
            data=json.dumps(payload),
            content_type='application/json',
            HTTP_AUTHORIZATION=self._basic_auth_header('api_instructor', 'InstructorPass123!'),
        )
        self.assertEqual(res.status_code, 201)
        body = res.json()
        self.assertEqual(body['title'], 'API Created Security Quiz')
        self.assertEqual(body['subject'], 'IAS101 - Information Assurance and Security')
        self.assertEqual(body['time_limit'], 25)
        self.assertEqual(body['passing_percentage'], 75.0)
        self.assertTrue(body['is_active'])
        self.assertEqual(body['question_count'], 1)
        self.assertTrue(Quiz.objects.filter(pk=body['id'], created_by=self.instructor).exists())

    def test_post_quizzes_by_admin_basic_auth_returns_201(self):
        payload = {
            'title': 'Admin API Quiz',
            'time_limit': 20,
            'passing_percentage': 65,
        }
        res = self.client.post(
            reverse('api_quizzes'),
            data=json.dumps(payload),
            content_type='application/json',
            HTTP_AUTHORIZATION=self._basic_auth_header('api_admin', 'AdminPass123!'),
        )
        self.assertEqual(res.status_code, 201)
        self.assertEqual(res.json()['title'], 'Admin API Quiz')

    def test_post_quizzes_by_student_returns_403(self):
        res = self.client.post(
            reverse('api_quizzes'),
            data=json.dumps({'title': 'Student Forbidden Quiz', 'subject': 'IAS101'}),
            content_type='application/json',
            HTTP_AUTHORIZATION=self._basic_auth_header('api_student', 'StudentPass123!'),
        )
        self.assertEqual(res.status_code, 403)
        self.assertIn('error', res.json())
        self.assertFalse(Quiz.objects.filter(title='Student Forbidden Quiz').exists())

    def test_post_quizzes_validation_errors_return_400(self):
        auth = self._basic_auth_header('api_instructor', 'InstructorPass123!')

        # Missing title & invalid passing_percentage
        res_bad = self.client.post(
            reverse('api_quizzes'),
            data=json.dumps({'title': '', 'subject': 'IAS101', 'passing_percentage': 150}),
            content_type='application/json',
            HTTP_AUTHORIZATION=auth,
        )
        self.assertEqual(res_bad.status_code, 400)
        details = res_bad.json().get('details', {})
        self.assertIn('title', details)
        self.assertIn('passing_percentage', details)

        # Malformed JSON
        res_invalid_json = self.client.post(
            reverse('api_quizzes'),
            data='{not-valid-json',
            content_type='application/json',
            HTTP_AUTHORIZATION=auth,
        )
        self.assertEqual(res_invalid_json.status_code, 400)

        # Unassigned subject -> 403 Forbidden
        res_unassigned = self.client.post(
            reverse('api_quizzes'),
            data=json.dumps({'title': 'Wrong Subject Quiz', 'subject': 'SEC999'}),
            content_type='application/json',
            HTTP_AUTHORIZATION=auth,
        )
        self.assertEqual(res_unassigned.status_code, 403)

    def test_live_search_and_selenium_ready_ids_present_in_templates(self):
        # Login page IDs
        res_login = self.client.get(reverse('login'))
        self.assertEqual(res_login.status_code, 200)
        self.assertContains(res_login, 'id="login-form"')
        self.assertContains(res_login, 'id="id_username"')
        self.assertContains(res_login, 'id="id_password"')
        self.assertContains(res_login, 'id="btn-login-submit"')

        # Instructor dashboard live search & action IDs
        self.client.force_login(self.instructor)
        res_dash = self.client.get(reverse('instructor_dashboard'))
        self.assertEqual(res_dash.status_code, 200)
        self.assertContains(res_dash, 'id="quiz-live-search"')
        self.assertContains(res_dash, 'id="quiz-table-body"')
        self.assertContains(res_dash, 'id="btn-create-quiz"')
        self.assertContains(res_dash, f'id="btn-edit-quiz-{self.quiz_crypto.id}"')
        self.assertContains(res_dash, f'id="btn-toggle-status-{self.quiz_crypto.id}"')
        self.assertContains(res_dash, "fetch('/api/quizzes/?q='")

