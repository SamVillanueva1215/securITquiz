import base64
import binascii
import csv
import ipaddress
import json
import random
import re
import uuid
import datetime
from urllib.parse import urlencode
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib import messages
from django.contrib.auth import login, logout, authenticate
from django.contrib.auth.models import User
from django.contrib.sessions.models import Session
from django.core.exceptions import ValidationError
from django.db import IntegrityError, connection, models, transaction
from django.http import HttpResponse, HttpResponseNotAllowed, JsonResponse
from django.urls import reverse
from django.utils import timezone
from django.utils.crypto import constant_time_compare
from django.utils.dateparse import parse_datetime
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.csrf import csrf_exempt
from django.contrib.auth.decorators import login_required

from .models import (
    Section,
    Subject,
    Quiz,
    QuizSubmission,
    Question,
    StudentProfile,
    InstructorProfile,
    ActiveSession,
    DeviceAuthorizationRequest,
    QuizAttempt,
    ExamFocusEvent,
    SecurityLog,
    AuditLog
)
from .forms import (
    StudentRegistrationForm,
    InstructorRegistrationForm,
    EmailOrUsernameAuthenticationForm,
    QuizForm,
    PinVerificationForm,
    validate_questions_data,
    generate_secure_pin
)
from .decorators import student_required, instructor_required, admin_required
from .crypto import generate_dsa_signature, verify_dsa_signature
from .middleware import (
    get_client_ip,
    cleanup_expired_sessions,
    get_or_create_device_id,
    is_student_session_enforced,
    is_active_session_live,
)
from .notifications import (
    notify_student_submission_confirmation,
    notify_instructor_new_submission,
    notify_instructor_dsa_failure,
    notify_students_results_released,
    notify_suspicious_security_event,
    notify_device_auth_requested,
    notify_device_auth_approved,
    notify_device_auth_denied,
    notify_device_auth_expired,
)


# ==============================================================================
# Public Views & Authentication
# ==============================================================================

_FORBIDDEN_PUBLIC_ROLES = {
    'admin',
    'administrator',
    'superadmin',
    'superuser',
    'staff',
    'root',
}
_ROLE_PARAM_KEYS = (
    'role',
    'group',
    'groups',
    'account_type',
    'user_type',
)
_FLAG_PARAM_KEYS = (
    'is_staff',
    'is_superuser',
    'is_active',
    'permissions',
    'user_permissions',
)


def _check_public_admin_registration_attempt(request):
    """
    Detects manipulated query or POST parameters attempting to submit
    privileged roles, group overrides, or staff/superuser/permission flags.
    """
    if request.method == 'POST':
        for key in _ROLE_PARAM_KEYS + _FLAG_PARAM_KEYS:
            if key in request.POST:
                return True

    for key in _ROLE_PARAM_KEYS:
        val = request.GET.get(key, '').strip().lower()
        if val in _FORBIDDEN_PUBLIC_ROLES:
            return True
    for key in _FLAG_PARAM_KEYS:
        if key in request.GET:
            return True
    return False


def _render_forbidden_admin_registration(request, reason='Public Administrator registration is strictly prohibited.'):
    AuditLog.objects.create(
        actor=request.user if request.user.is_authenticated else None,
        actor_username=request.user.username if request.user.is_authenticated else 'anonymous',
        action='UNAUTHORIZED_ACCESS_ATTEMPT',
        ip_address=get_client_ip(request),
        status='BLOCKED',
        details=f"Blocked unauthorized registration attempt: {reason}"
    )
    return render(
        request,
        'quiz/403.html',
        {
            'required_roles': ['Unauthenticated Public Visitor'],
            'user_roles': (
                list(request.user.groups.values_list('name', flat=True))
                if request.user.is_authenticated else ['Public Visitor']
            ),
            'denial_reason': reason,
        },
        status=403
    )


def _get_role_landing_url(user):
    if user.groups.filter(name='Instructor').exists():
        return reverse('instructor_dashboard')
    if user.groups.filter(name='Administrator').exists() or user.is_superuser:
        return reverse('security_logs')
    return reverse('student_dashboard')


def _get_safe_redirect_target(request, user):
    """
    Returns a validated local redirect URL if `next` is trusted, or falls
    back to the user's authoritative role landing URL. Prevents open redirects.
    """
    landing_url = _get_role_landing_url(user)

    # Unapproved instructors always go to instructor_dashboard (denied 403)
    if user.groups.filter(name='Instructor').exists():
        profile = getattr(user, 'instructor_profile', None)
        if not profile or not profile.is_authorized():
            return reverse('instructor_dashboard')

    next_url = (request.POST.get('next') or request.GET.get('next') or '').strip()
    if next_url and url_has_allowed_host_and_scheme(
        url=next_url,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        return next_url

    return landing_url


def home(request):
    return render(request, 'quiz/index.html')


def register(request):
    """
    Public student registration endpoint.
    Preserves existing student registration functionality.
    Guards against unauthorized public administrator registration attempts
    and blocks authenticated users from creating extra accounts or changing roles.
    """
    if _check_public_admin_registration_attempt(request):
        return _render_forbidden_admin_registration(request)

    if request.user.is_authenticated:
        if request.method == 'POST':
            return _render_forbidden_admin_registration(
                request,
                reason='Authenticated users cannot register additional accounts or modify roles.'
            )
        return redirect(_get_role_landing_url(request.user))

    role_requested = request.GET.get('role', '').strip().lower()
    if role_requested == 'instructor':
        return redirect('register_instructor')

    if request.method == 'POST':
        form = StudentRegistrationForm(request.POST)
        if form.is_valid():
            try:
                user = form.save()
            except ValidationError as exc:
                active_sections = Section.objects.filter(
                    is_active=True
                ).order_by('name', 'academic_year')
                form.fields['section'].queryset = active_sections
                form.has_active_sections = active_sections.exists()
                form.add_error('section', exc)
            else:
                ip = get_client_ip(request)
                AuditLog.objects.create(
                    actor=user,
                    actor_username=user.username,
                    action='LOGIN_SUCCESS',
                    ip_address=ip,
                    status='REGISTERED',
                    details=f"Student account registered: {user.username}"
                )
                messages.success(
                    request,
                    'Your student account has been created successfully! You can now log in.'
                )
                return redirect('login')
    else:
        form = StudentRegistrationForm()

    return render(request, 'quiz/register.html', {
        'form': form,
        'registration_type': 'student',
        'has_active_sections': form.has_active_sections,
    })


def register_instructor(request):
    """
    Public instructor registration endpoint.
    Validates official @ua.edu.ph instructor email format and initializes an
    authorized InstructorProfile so the instructor can access their dashboard immediately.
    Guards against unauthorized public administrator registration attempts
    and blocks authenticated users from creating extra accounts or changing roles.
    """
    if _check_public_admin_registration_attempt(request):
        return _render_forbidden_admin_registration(request)

    if request.user.is_authenticated:
        if request.method == 'POST':
            return _render_forbidden_admin_registration(
                request,
                reason='Authenticated users cannot register additional accounts or modify roles.'
            )
        return redirect(_get_role_landing_url(request.user))

    if request.method == 'POST':
        form = InstructorRegistrationForm(request.POST)
        if form.is_valid():
            user = form.save()
            ip = get_client_ip(request)
            AuditLog.objects.create(
                actor=user,
                actor_username=user.username,
                action='INSTRUCTOR_REGISTERED',
                ip_address=ip,
                status='APPROVED',
                details=f"Instructor account registered: {user.username} ({user.email})"
            )
            messages.success(
                request,
                'Your instructor account has been created successfully! You can now log in to access the instructor dashboard.'
            )
            return redirect('login')
    else:
        form = InstructorRegistrationForm()

    return render(request, 'quiz/register_instructor.html', {
        'form': form,
        'registration_type': 'instructor',
    })


def _reject_duplicate_student_login(request, form, user, ip, device_id):
    """
    Records security/audit events for a rejected duplicate Student login
    without exposing passwords, hashes, or session keys, and re-renders login.
    """
    SecurityLog.objects.create(
        username_attempted=user.username,
        ip_address=ip,
        is_success=False,
        action='BLOCKED_CONCURRENT_LOGIN'
    )
    AuditLog.objects.create(
        actor=user,
        actor_username=user.username,
        action='CONCURRENT_LOGIN_BLOCKED',
        ip_address=ip,
        device_id=device_id,
        status='BLOCKED',
        details="Rejected duplicate Student login while an active session already exists."
    )
    notify_suspicious_security_event(
        user=user,
        ip_address=ip,
        event_type="Blocked Duplicate Login Attempt",
        details=(
            f"A duplicate login attempt for your account was rejected from IP address {ip} "
            "because an active session is already open."
        )
    )
    err_msg = (
        "This student account already has an active session on another device or browser. "
        "Please log out from your existing session before logging in again."
    )
    form.add_error(None, err_msg)
    messages.error(request, err_msg)
    next_url = (request.POST.get('next') or request.GET.get('next') or '').strip()
    return render(request, 'quiz/login.html', {'form': form, 'next': next_url})


def user_login(request):
    """
    Handles role-based authentication and Student-only Single-Active-Session Enforcement.
    - Students with a live active session on another browser/device have second logins rejected;
      the first session remains active and untouched.
    - Stale, expired, deleted, or password-invalidated Student sessions are automatically cleaned up.
    - Instructors and Administrators are permitted concurrent sessions across devices.
    - Untrusted `next` redirects are rejected to prevent open redirects.
    """
    if request.user.is_authenticated:
        return redirect(_get_safe_redirect_target(request, request.user))

    if request.method == 'POST':
        form = EmailOrUsernameAuthenticationForm(request, data=request.POST)
        ip = get_client_ip(request)

        if form.is_valid():
            user = form.get_user()
            is_student = user.groups.filter(name='Student').exists()
            is_instructor = user.groups.filter(name='Instructor').exists()
            is_admin = user.groups.filter(name='Administrator').exists() or user.is_superuser

            if not (is_student or is_instructor or is_admin):
                SecurityLog.objects.create(
                    username_attempted=user.username,
                    ip_address=ip,
                    is_success=False,
                    action='LOGIN_FAILED'
                )
                AuditLog.objects.create(
                    actor=user,
                    actor_username=user.username,
                    action='UNAUTHORIZED_ACCESS_ATTEMPT',
                    ip_address=ip,
                    status='DENIED',
                    details="Login blocked: account has no recognized securITquiz role."
                )
                err_msg = 'Your account does not have a valid securITquiz role.'
                form.add_error(None, err_msg)
                messages.error(request, err_msg)
                return render(request, 'quiz/login.html', {'form': form})

            device_id = get_or_create_device_id(request)
            enforce_single_session = is_student_session_enforced(user)

            if enforce_single_session:
                # Lock User row where supported (PostgreSQL) to serialize concurrent logins
                try:
                    with transaction.atomic():
                        if connection.features.has_select_for_update:
                            User.objects.select_for_update().get(pk=user.pk)
                            active_session = ActiveSession.objects.select_for_update().filter(user=user).first()
                        else:
                            active_session = ActiveSession.objects.filter(user=user).first()

                        if active_session and is_active_session_live(user, active_session, ip_address=ip):
                            if active_session.session_key != request.session.session_key:
                                return _reject_duplicate_student_login(request, form, user, ip, device_id)

                        # No live conflicting session: rotate/establish Django session & ActiveSession
                        login(request, user)
                        new_session_key = request.session.session_key
                        if not new_session_key:
                            request.session.save()
                            new_session_key = request.session.session_key

                        ActiveSession.objects.create(
                            user=user,
                            session_key=new_session_key,
                            device_id=device_id,
                            ip_address=ip,
                            last_activity=timezone.now()
                        )
                except IntegrityError:
                    # Defense-in-depth fallback (e.g. SQLite concurrent race on OneToOneField UNIQUE)
                    if request.user.is_authenticated:
                        logout(request)
                    return _reject_duplicate_student_login(request, form, user, ip, device_id)
            else:
                # Instructors and Administrators are not restricted by Student single-session lock
                with transaction.atomic():
                    login(request, user)
                    if not request.session.session_key:
                        request.session.save()

            with transaction.atomic():
                SecurityLog.objects.create(
                    username_attempted=user.username,
                    ip_address=ip,
                    is_success=True,
                    action='LOGIN_SUCCESS'
                )
                AuditLog.objects.create(
                    actor=user,
                    actor_username=user.username,
                    action='SESSION_CREATED',
                    ip_address=ip,
                    device_id=device_id,
                    status='CREATED',
                    details="New authenticated session created."
                )
                AuditLog.objects.create(
                    actor=user,
                    actor_username=user.username,
                    action='LOGIN_SUCCESS',
                    ip_address=ip,
                    device_id=device_id,
                    status='SUCCESS',
                    details="User logged in successfully."
                )

            return redirect(_get_safe_redirect_target(request, user))

        else:
            username_attempted = request.POST.get('username', 'Unknown')
            SecurityLog.objects.create(
                username_attempted=username_attempted,
                ip_address=ip,
                is_success=False,
                action='LOGIN_FAILED'
            )
            AuditLog.objects.create(
                actor_username=username_attempted,
                action='LOGIN_FAILED',
                ip_address=ip,
                status='FAILED',
                details="Invalid username/email or password credentials."
            )
            messages.error(request, 'Invalid username/email or password.')

    else:
        form = EmailOrUsernameAuthenticationForm()

    return render(request, 'quiz/login.html', {
        'form': form,
        'next': request.GET.get('next', ''),
    })


def waiting_for_approval(request):
    """
    Renders the Waiting for Approval screen on Device B while awaiting Device A's response.
    Device B remains unauthenticated during this phase.
    """
    if request.user.is_authenticated:
        return redirect(_get_role_landing_url(request.user))

    req_id = request.session.get('device_auth_request_id')
    if not req_id:
        return redirect('login')

    auth_req = DeviceAuthorizationRequest.objects.filter(
        id=req_id,
        requesting_session_key=request.session.session_key
    ).first()

    if not auth_req:
        request.session.pop('device_auth_request_id', None)
        request.session.pop('pending_user_id', None)
        request.session.pop('pending_backend', None)
        messages.error(request, "Authorization request not found. Please log in again.")
        return redirect('login')

    # Check for expiration
    auth_req.check_expiration()
    remaining_seconds = max(0, int((auth_req.expires_at - timezone.now()).total_seconds()))

    active_session = ActiveSession.objects.filter(user=auth_req.user).first()

    return render(request, 'quiz/waiting_for_approval.html', {
        'auth_req': auth_req,
        'remaining_seconds': remaining_seconds,
        'account_username': auth_req.user.username,
        'existing_ip': active_session.ip_address if active_session else 'Unknown',
    })


def check_approval_status(request):
    """
    JSON polling endpoint for Device B to check if Device A approved or denied the login request.
    Handles automatic promotion of Device B to active session upon approval.
    """
    req_id = request.session.get('device_auth_request_id')
    if not req_id:
        return JsonResponse({'status': 'NOT_FOUND', 'message': 'No pending authorization request.'})

    with transaction.atomic():
        auth_req = DeviceAuthorizationRequest.objects.select_for_update().filter(
            id=req_id,
            requesting_session_key=request.session.session_key
        ).first()

        if not auth_req:
            return JsonResponse({'status': 'NOT_FOUND', 'message': 'Request not found.'})

        now = timezone.now()

        # Check expiration
        if auth_req.status == 'PENDING' and auth_req.is_expired():
            auth_req.status = 'EXPIRED'
            auth_req.resolved_at = now
            auth_req.save(update_fields=['status', 'resolved_at'])

            AuditLog.objects.create(
                actor=auth_req.user,
                actor_username=auth_req.user.username,
                action='DEVICE_AUTHORIZATION_EXPIRED',
                ip_address=auth_req.requesting_ip,
                device_id=auth_req.requesting_device_id or '',
                status='EXPIRED',
                details=f"Device authorization request #{auth_req.id} timed out after 60 seconds without response."
            )
            AuditLog.objects.create(
                actor=auth_req.user,
                actor_username=auth_req.user.username,
                action='DEVICE_AUTH_EXPIRED',
                ip_address=auth_req.requesting_ip,
                device_id=auth_req.requesting_device_id or '',
                status='EXPIRED',
                details=f"Device authorization request #{auth_req.id} timed out after 60 seconds without response."
            )
            SecurityLog.objects.create(
                username_attempted=auth_req.user.username,
                ip_address=auth_req.requesting_ip,
                is_success=False,
                action='DEVICE_AUTH_EXPIRED'
            )
            notify_device_auth_expired(
                user=auth_req.user,
                requesting_ip=auth_req.requesting_ip
            )

        if auth_req.status == 'PENDING':
            remaining = max(0, int((auth_req.expires_at - now).total_seconds()))
            return JsonResponse({'status': 'PENDING', 'remaining_seconds': remaining})

        elif auth_req.status == 'DENIED':
            request.session.pop('device_auth_request_id', None)
            request.session.pop('pending_user_id', None)
            request.session.pop('pending_backend', None)
            return JsonResponse({
                'status': 'DENIED',
                'message': 'Login request was denied by the active device. Your login was cancelled.'
            })

        elif auth_req.status == 'EXPIRED':
            request.session.pop('device_auth_request_id', None)
            request.session.pop('pending_user_id', None)
            request.session.pop('pending_backend', None)
            return JsonResponse({
                'status': 'EXPIRED',
                'message': 'Login authorization request timed out after 1 minute without approval. Please log in again.'
            })

        elif auth_req.status == 'APPROVED':
            # Enforce Student single-active-session restriction: never allow promotion over live Student session
            user = auth_req.user
            if is_student_session_enforced(user):
                old_active = ActiveSession.objects.filter(user=user).first()
                if old_active and is_active_session_live(user, old_active, ip_address=get_client_ip(request)):
                    request.session.pop('device_auth_request_id', None)
                    request.session.pop('pending_user_id', None)
                    request.session.pop('pending_backend', None)
                    return JsonResponse({
                        'status': 'DENIED',
                        'message': 'Student account already has an active session.'
                    }, status=403)

            backend = request.session.get('pending_backend')
            user.backend = backend
            device_id = auth_req.requesting_device_id or get_or_create_device_id(request)

            # Invalidate old session in Django session database
            old_active = ActiveSession.objects.filter(user=user).first()
            if old_active:
                Session.objects.filter(session_key=old_active.session_key).delete()

            login(request, user)
            new_session_key = request.session.session_key
            if not new_session_key:
                request.session.save()
                new_session_key = request.session.session_key

            ActiveSession.objects.update_or_create(
                user=user,
                defaults={
                    'session_key': new_session_key,
                    'device_id': device_id,
                    'ip_address': auth_req.requesting_ip,
                    'last_activity': now
                }
            )

            # Invalidate any other pending requests for this user
            DeviceAuthorizationRequest.objects.filter(
                user=user,
                status='PENDING'
            ).exclude(id=auth_req.id).update(status='EXPIRED', resolved_at=now)

            SecurityLog.objects.create(
                username_attempted=user.username,
                ip_address=auth_req.requesting_ip,
                is_success=True,
                action='DEVICE_SWITCH_CONFIRMED'
            )
            AuditLog.objects.create(
                actor=user,
                actor_username=user.username,
                action='DEVICE_AUTHORIZATION_TRANSFERRED',
                ip_address=auth_req.requesting_ip,
                device_id=device_id,
                status='TRANSFERRED',
                details="Device authorization completed. Authority transferred to Device B."
            )
            AuditLog.objects.create(
                actor=user,
                actor_username=user.username,
                action='DEVICE_SWITCH_CONFIRMED',
                ip_address=auth_req.requesting_ip,
                device_id=device_id,
                status='CONFIRMED',
                details="Device authorization completed. Device B is now the active session authority."
            )
            AuditLog.objects.create(
                actor=user,
                actor_username=user.username,
                action='SESSION_CREATED',
                ip_address=auth_req.requesting_ip,
                device_id=device_id,
                status='CREATED',
                details="Device B session established following mutual authorization."
            )

            # Clean up pending state
            request.session.pop('device_auth_request_id', None)
            request.session.pop('pending_user_id', None)
            request.session.pop('pending_backend', None)

            redirect_url = _get_role_landing_url(user)
            return JsonResponse({
                'status': 'APPROVED',
                'redirect_url': redirect_url
            })

    return JsonResponse({'status': 'UNKNOWN'})


def cancel_authorization_request(request):
    """
    Cancels pending authorization from Device B and redirects to login.
    """
    req_id = request.session.get('device_auth_request_id')
    ip = get_client_ip(request)

    if req_id:
        with transaction.atomic():
            auth_req = DeviceAuthorizationRequest.objects.select_for_update().filter(
                id=req_id,
                requesting_session_key=request.session.session_key
            ).first()

            if auth_req and auth_req.status == 'PENDING':
                auth_req.status = 'DENIED'
                auth_req.resolved_at = timezone.now()
                auth_req.save(update_fields=['status', 'resolved_at'])

                AuditLog.objects.create(
                    actor=auth_req.user,
                    actor_username=auth_req.user.username,
                    action='DEVICE_SWITCH_CANCELLED',
                    ip_address=ip,
                    status='CANCELLED',
                    details="Device authorization was cancelled by the requesting device."
                )
                SecurityLog.objects.create(
                    username_attempted=auth_req.user.username,
                    ip_address=ip,
                    is_success=False,
                    action='DEVICE_SWITCH_CANCELLED'
                )

    request.session.pop('device_auth_request_id', None)
    request.session.pop('pending_user_id', None)
    request.session.pop('pending_backend', None)
    messages.info(request, "Login request cancelled.")
    return redirect('login')


@login_required
def pending_device_request(request):
    """
    JSON endpoint polled by Device A (active session) to detect incoming login requests.
    Strictly verifies that only the currently active session receives requests.
    """
    active_session = ActiveSession.objects.filter(user=request.user).first()
    if not active_session or active_session.session_key != request.session.session_key:
        return JsonResponse({'has_request': False})

    now = timezone.now()
    pending = DeviceAuthorizationRequest.objects.filter(
        user=request.user,
        status='PENDING',
        expires_at__gt=now
    ).order_by('-created_at').first()

    if pending:
        remaining = max(0, int((pending.expires_at - now).total_seconds()))
        return JsonResponse({
            'has_request': True,
            'request_id': pending.id,
            'ip_address': pending.requesting_ip or 'Unknown',
            'user_agent': pending.requesting_user_agent or 'Unknown Device',
            'remaining_seconds': remaining
        })

    return JsonResponse({'has_request': False})


@login_required
def respond_device_request(request):
    """
    Handles Device A's Approve or Deny action on an incoming device login request.
    Security:
    - POST only, CSRF-protected.
    - Strictly checks that request.session.session_key == active_session.session_key.
    - Prevents expired or reused requests from being approved.
    - If approved, marks request APPROVED, records audit trails, and logs out Device A immediately.
    """
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': 'POST method required.'}, status=405)

    active_session = ActiveSession.objects.filter(user=request.user).first()
    if not active_session or active_session.session_key != request.session.session_key:
        return JsonResponse({
            'status': 'error',
            'message': 'Only the currently active session can approve or deny login requests.'
        }, status=403)

    try:
        data = json.loads(request.body) if request.content_type == 'application/json' else request.POST
        request_id = data.get('request_id')
        decision = data.get('decision')
    except Exception:
        return JsonResponse({'status': 'error', 'message': 'Invalid request payload.'}, status=400)

    if not request_id or decision not in ['approve', 'deny']:
        return JsonResponse({'status': 'error', 'message': 'Invalid parameters.'}, status=400)

    ip = get_client_ip(request)

    with transaction.atomic():
        auth_req = DeviceAuthorizationRequest.objects.select_for_update().filter(
            id=request_id,
            user=request.user
        ).first()

        if not auth_req:
            return JsonResponse({'status': 'error', 'message': 'Authorization request not found.'}, status=404)

        if auth_req.status != 'PENDING' or auth_req.is_expired():
            if auth_req.status == 'PENDING':
                auth_req.status = 'EXPIRED'
                auth_req.resolved_at = timezone.now()
                auth_req.save(update_fields=['status', 'resolved_at'])
            return JsonResponse({
                'status': 'error',
                'message': 'This authorization request has already expired or been resolved.'
            }, status=400)

        now = timezone.now()

        if decision == 'approve':
            auth_req.status = 'APPROVED'
            auth_req.resolved_at = now
            auth_req.resolved_by_session_key = request.session.session_key
            auth_req.save(update_fields=['status', 'resolved_at', 'resolved_by_session_key'])

            # Automatically cancel any other lingering pending requests for this user
            DeviceAuthorizationRequest.objects.filter(
                user=request.user,
                status='PENDING'
            ).exclude(id=auth_req.id).update(status='EXPIRED', resolved_at=now)

            AuditLog.objects.create(
                actor=request.user,
                actor_username=request.user.username,
                action='DEVICE_AUTHORIZATION_APPROVED',
                ip_address=ip,
                device_id=active_session.device_id or '',
                status='APPROVED',
                details="Device authorization approved by active session. Transferring authority to Device B."
            )
            AuditLog.objects.create(
                actor=request.user,
                actor_username=request.user.username,
                action='DEVICE_AUTH_APPROVED',
                ip_address=ip,
                device_id=active_session.device_id or '',
                status='APPROVED',
                details="Device authorization approved by active session. Transferring authority to Device B."
            )
            SecurityLog.objects.create(
                username_attempted=request.user.username,
                ip_address=ip,
                is_success=True,
                action='DEVICE_AUTH_APPROVED'
            )

            # Send email notification for approval
            notify_device_auth_approved(
                user=request.user,
                requesting_ip=auth_req.requesting_ip,
                approver_ip=ip
            )

            # Log out Device A immediately
            logout(request)

            return JsonResponse({
                'status': 'ok',
                'decision': 'approved',
                'logged_out': True,
                'redirect_url': '/login/'
            })

        else:  # decision == 'deny'
            auth_req.status = 'DENIED'
            auth_req.resolved_at = now
            auth_req.resolved_by_session_key = request.session.session_key
            auth_req.save(update_fields=['status', 'resolved_at', 'resolved_by_session_key'])

            AuditLog.objects.create(
                actor=request.user,
                actor_username=request.user.username,
                action='DEVICE_AUTHORIZATION_DENIED',
                ip_address=ip,
                device_id=active_session.device_id or '',
                status='DENIED',
                details="Device authorization denied by active session for new login attempt."
            )
            AuditLog.objects.create(
                actor=request.user,
                actor_username=request.user.username,
                action='DEVICE_AUTH_DENIED',
                ip_address=ip,
                device_id=active_session.device_id or '',
                status='DENIED',
                details="Device authorization denied by active session for new login attempt."
            )
            SecurityLog.objects.create(
                username_attempted=request.user.username,
                ip_address=ip,
                is_success=False,
                action='DEVICE_AUTH_DENIED'
            )

            # Send email notification for denial
            notify_device_auth_denied(
                user=request.user,
                requesting_ip=auth_req.requesting_ip,
                denier_ip=ip
            )

            return JsonResponse({
                'status': 'ok',
                'decision': 'denied',
                'logged_out': False
            })


def confirm_device_switch(request):
    """
    Device switching is disabled for Student accounts under Phase 2C single-active-session enforcement.
    """
    if request.method != 'POST':
        return redirect('login')

    user_id = request.session.get('pending_switch_user_id') or request.session.get('pending_user_id')
    if user_id:
        user = User.objects.filter(id=user_id).first()
        if user and is_student_session_enforced(user):
            request.session.pop('pending_switch_user_id', None)
            request.session.pop('pending_switch_backend', None)
            request.session.pop('pending_user_id', None)
            request.session.pop('pending_backend', None)
            messages.error(
                request,
                "Device switching is disabled for student accounts. "
                "Please log out from your existing session before logging in again."
            )
            return redirect('login')

    messages.error(request, "No pending login session found. Please log in again.")
    return redirect('login')


def cancel_device_switch(request):
    """
    Cancels device switch request and preserves the existing session on the other device.
    """
    user_id = request.session.get('pending_switch_user_id') or request.session.get('pending_user_id')
    ip = get_client_ip(request)
    if user_id:
        user = User.objects.filter(id=user_id).first()
        uname = user.username if user else 'Unknown'
        SecurityLog.objects.create(
            username_attempted=uname,
            ip_address=ip,
            is_success=False,
            action='DEVICE_SWITCH_CANCELLED'
        )
        AuditLog.objects.create(
            actor=user,
            actor_username=uname,
            action='DEVICE_SWITCH_CANCELLED',
            ip_address=ip,
            status='CANCELLED',
            details="Device switch was cancelled by user. Original session preserved."
        )

    request.session.pop('pending_switch_user_id', None)
    request.session.pop('pending_switch_backend', None)
    request.session.pop('pending_user_id', None)
    request.session.pop('pending_backend', None)
    messages.info(request, "Login cancelled. Your existing session remains active on your other device.")
    return redirect('login')


def user_logout(request):
    """
    Secure POST-only, CSRF-protected logout endpoint.
    GET requests do not mutate authentication or session state.
    Releases ActiveSession only when session_key matches the current session.
    """
    if request.method != 'POST':
        return HttpResponseNotAllowed(['POST'])

    if request.user.is_authenticated:
        ip = get_client_ip(request)
        device_id = get_or_create_device_id(request)
        current_session_key = request.session.session_key

        if current_session_key:
            ActiveSession.objects.filter(
                user=request.user,
                session_key=current_session_key
            ).delete()

        SecurityLog.objects.create(
            username_attempted=request.user.username,
            ip_address=ip,
            is_success=True,
            action='LOGOUT'
        )
        AuditLog.objects.create(
            actor=request.user,
            actor_username=request.user.username,
            action='SESSION_LOGOUT',
            ip_address=ip,
            device_id=device_id,
            status='SUCCESS',
            details="User logged out cleanly and matching session terminated."
        )
        AuditLog.objects.create(
            actor=request.user,
            actor_username=request.user.username,
            action='LOGOUT',
            ip_address=ip,
            device_id=device_id,
            status='SUCCESS',
            details="User logged out cleanly."
        )

    logout(request)
    messages.success(request, 'You have successfully logged out.')
    return redirect('login')


# ==============================================================================
# Student Dashboard & Examination Workflow
# ==============================================================================

@student_required
def student_dashboard(request):
    """
    Renders available active quizzes (filtered by server-side subject and section
    eligibility) and completed student submissions.
    """
    active_quizzes = (
        Quiz.objects.filter(is_active=True)
        .select_related('subject')
        .prefetch_related('sections')
        .order_by('-created_at')
    )
    available_quizzes = [
        quiz for quiz in active_quizzes
        if quiz.is_student_eligible(request.user)
    ]

    completed_submissions = QuizSubmission.objects.filter(
        student=request.user
    ).select_related('quiz', 'quiz__subject')

    completed_quiz_ids = set(completed_submissions.values_list('quiz_id', flat=True))
    student_profile = (
        StudentProfile.objects.filter(user=request.user)
        .select_related('section')
        .prefetch_related('enrolled_subjects')
        .first()
    )
    enrolled_subjects = (
        student_profile.enrolled_subjects.filter(is_active=True).order_by('code', 'name')
        if student_profile
        else Subject.objects.none()
    )

    return render(request, 'quiz/student_dashboard.html', {
        'available_quizzes': available_quizzes,
        'completed_quizzes': completed_submissions,
        'completed_quiz_ids': completed_quiz_ids,
        'student_profile': student_profile,
        'student_section': student_profile.section if student_profile else None,
        'enrolled_subjects': enrolled_subjects,
        'now': timezone.now()
    })


@student_required
def verify_quiz_pin(request, quiz_id):
    """
    Renders the Access PIN verification page.
    Required before starting or resuming an exam attempt.
    """
    quiz = get_object_or_404(
        Quiz.objects.select_related('subject').prefetch_related('sections'),
        id=quiz_id,
    )
    ip = get_client_ip(request)

    # 1. Verify quiz is active
    if not quiz.is_active:
        messages.error(request, f"The quiz '{quiz.title}' is currently inactive and not accepting attempts.")
        return redirect('student_dashboard')

    # 1b. Enforce server-side Subject and Section access control
    is_eligible, denial_reason = quiz.check_student_access(request.user)
    if not is_eligible:
        AuditLog.objects.create(
            actor=request.user,
            actor_username=request.user.username,
            action='UNAUTHORIZED_ACCESS_ATTEMPT',
            ip_address=ip,
            device_id=get_or_create_device_id(request),
            quiz=quiz,
            status='DENIED',
            details=f"Unauthorized student quiz PIN access blocked for '{quiz.title}': {denial_reason}",
        )
        return render(request, 'quiz/403.html', {
            'required_roles': ['Authorized Subject / Section Student'],
            'error_message': denial_reason,
        }, status=403)

    # 2. Verify deadline
    if quiz.deadline and timezone.now() > quiz.deadline:
        messages.error(request, f"The deadline for '{quiz.title}' has passed. Submissions are no longer accepted.")
        return redirect('student_dashboard')

    # 3. Prevent duplicate submissions
    existing_submission = QuizSubmission.objects.filter(
        student=request.user,
        quiz=quiz
    ).first()
    if existing_submission:
        messages.warning(request, f"You have already submitted '{quiz.title}'. You cannot retake this quiz.")
        return redirect('quiz_result', submission_id=existing_submission.id)

    # 4. Verify questions exist
    if not quiz.questions.exists():
        messages.error(request, f"The quiz '{quiz.title}' has no questions available.")
        return redirect('student_dashboard')

    # 5. Check if attempt is in-progress or already completed
    existing_attempt = QuizAttempt.objects.filter(
        student=request.user,
        quiz=quiz,
    ).first()
    if existing_attempt and existing_attempt.is_completed:
        messages.warning(request, f"You have already submitted '{quiz.title}'. You cannot retake this quiz.")
        return redirect('student_dashboard')

    session_pin_key = f'pin_verified_quiz_{quiz.id}'

    # 6. Handle PIN verification (with constant-time compare and server-side failure throttling)
    pin_max_failed_attempts = 5
    pin_throttle_window_minutes = 5

    if request.method == 'POST':
        form = PinVerificationForm(request.POST)
        throttle_cutoff = timezone.now() - datetime.timedelta(minutes=pin_throttle_window_minutes)
        recent_failed_attempts = AuditLog.objects.filter(
            actor=request.user,
            quiz=quiz,
            action='PIN_VERIFY_FAILED',
            timestamp__gte=throttle_cutoff,
        ).count()
        if recent_failed_attempts >= pin_max_failed_attempts:
            AuditLog.objects.create(
                actor=request.user,
                actor_username=request.user.username,
                action='PIN_VERIFY_FAILED',
                ip_address=ip,
                quiz=quiz,
                status='THROTTLED',
                details="PIN verification throttled due to excessive failed attempts.",
            )
            messages.error(
                request,
                "Too many failed PIN attempts. Please wait a few minutes before trying again."
            )
            return render(request, 'quiz/verify_pin.html', {
                'quiz': quiz,
                'form': form,
                'has_in_progress_attempt': bool(existing_attempt),
            }, status=429)

        if form.is_valid():
            entered_pin = form.cleaned_data['access_pin'].strip().upper()
            expected_pin = quiz.access_pin.strip().upper()
            if constant_time_compare(entered_pin, expected_pin):
                request.session[session_pin_key] = True
                request.session[f'verified_quiz_{quiz.id}_user_{request.user.id}'] = True
                request.session.pop(f'quiz_{quiz.id}_rendered', None)

                AuditLog.objects.create(
                    actor=request.user,
                    actor_username=request.user.username,
                    action='PIN_VERIFY_SUCCESS',
                    ip_address=ip,
                    quiz=quiz,
                    status='SUCCESS',
                    details=f"Access PIN verified for '{quiz.title}'.",
                )

                if existing_attempt:
                    AuditLog.objects.create(
                        actor=request.user,
                        actor_username=request.user.username,
                        action='EXAM_ATTEMPT_RESUMED',
                        ip_address=ip,
                        quiz=quiz,
                        status='RESUMED',
                        details=f"In-progress attempt resumed after PIN re-verification (Question index {existing_attempt.current_question_index + 1})."
                    )
                    messages.success(request, f"Access PIN verified! Resuming '{quiz.title}'.")
                else:
                    # Initialize stable randomized question order
                    qids = list(quiz.questions.values_list('id', flat=True))
                    random.shuffle(qids)

                    calc_deadline = min(
                        timezone.now() + datetime.timedelta(minutes=quiz.time_limit_minutes),
                        quiz.deadline
                    )

                    new_attempt = QuizAttempt.objects.create(
                        student=request.user,
                        quiz=quiz,
                        deadline=calc_deadline,
                        question_order=qids,
                        saved_answers={},
                        locked_question_ids=[],
                        current_question_index=0
                    )
                    AuditLog.objects.create(
                        actor=request.user,
                        actor_username=request.user.username,
                        action='EXAM_ATTEMPT_STARTED',
                        ip_address=ip,
                        quiz=quiz,
                        status='STARTED',
                        details=f"Exam attempt started for '{quiz.title}'. Deadline: {calc_deadline}."
                    )
                    messages.success(request, f"Access PIN verified! You may now begin '{quiz.title}'.")

                return redirect('take_quiz', quiz_id=quiz.id)
            else:
                AuditLog.objects.create(
                    actor=request.user,
                    actor_username=request.user.username,
                    action='PIN_VERIFY_FAILED',
                    ip_address=ip,
                    quiz=quiz,
                    status='FAILED',
                    details="Incorrect PIN entered."
                )
                messages.error(request, "Invalid Access PIN. Please check the PIN provided by your instructor and try again.")
    else:
        form = PinVerificationForm()

    return render(request, 'quiz/verify_pin.html', {
        'quiz': quiz,
        'form': form,
        'has_in_progress_attempt': bool(existing_attempt),
    })


@student_required
def take_quiz(request, quiz_id):
    """
    Renders the sequential examination interface.
    Features:
    - Checks deadline first.
    - Prevents duplicate submissions.
    - Requires Access PIN verification.
    - PIN re-entry required on page reload/refresh.
    - Preserves examination timer and in-progress answers across attempts.
    - Sequential question navigation: locks answered questions when moving forward.
    - Automatic submission on timer expiration.
    - Stable question randomization across attempt.
    """
    quiz = get_object_or_404(
        Quiz.objects.select_related('subject').prefetch_related('sections'),
        id=quiz_id,
    )
    ip = get_client_ip(request)

    # 0. Verify quiz is active and student is authorized for the quiz's Subject & Sections
    if not quiz.is_active:
        messages.error(request, f"The quiz '{quiz.title}' is currently inactive and not accepting attempts.")
        return redirect('student_dashboard')

    is_eligible, denial_reason = quiz.check_student_access(request.user)
    if not is_eligible:
        AuditLog.objects.create(
            actor=request.user,
            actor_username=request.user.username,
            action='UNAUTHORIZED_ACCESS_ATTEMPT',
            ip_address=ip,
            device_id=get_or_create_device_id(request),
            quiz=quiz,
            status='DENIED',
            details=f"Unauthorized student quiz access blocked for '{quiz.title}': {denial_reason}",
        )
        return render(request, 'quiz/403.html', {
            'required_roles': ['Authorized Subject / Section Student'],
            'error_message': denial_reason,
        }, status=403)

    # 1. Prevent duplicate submissions
    existing_submission = QuizSubmission.objects.filter(
        student=request.user,
        quiz=quiz
    ).first()
    if existing_submission:
        messages.warning(request, f"You have already submitted '{quiz.title}'.")
        return redirect('quiz_result', submission_id=existing_submission.id)

    # 2. Verify deadline (finalize any active in-progress attempt using previously saved answers)
    if quiz.deadline and timezone.now() > quiz.deadline:
        active_attempt = QuizAttempt.objects.filter(
            student=request.user,
            quiz=quiz,
            is_completed=False,
        ).first()
        if active_attempt:
            return _finalize_quiz_submission(request, quiz, active_attempt, is_timeout=True)
        messages.error(
            request,
            f"The deadline for '{quiz.title}' has passed. Submissions are no longer accepted."
        )
        return redirect('student_dashboard')

    # 3. Check PIN session authorization (supporting both session keys)
    session_pin_key = f'pin_verified_quiz_{quiz.id}'
    legacy_pin_key = f'verified_quiz_{quiz.id}_user_{request.user.id}'
    rendered_key = f'quiz_{quiz.id}_rendered'

    if not request.session.get(session_pin_key) and not request.session.get(legacy_pin_key):
        messages.warning(
            request,
            f"Please enter the Quiz Access PIN to begin '{quiz.title}'."
        )
        return redirect('verify_quiz_pin', quiz_id=quiz.id)

    # 3.1 Refresh Detection: if page was already rendered, require PIN re-verification (Part 4.2)
    if request.method == 'GET':
        if request.session.get(rendered_key):
            request.session.pop(session_pin_key, None)
            request.session.pop(legacy_pin_key, None)
            request.session.pop(rendered_key, None)
            messages.info(request, "Quiz page was refreshed. Please re-enter your Access PIN to continue your attempt.")
            return redirect('verify_quiz_pin', quiz_id=quiz.id)
        request.session[rendered_key] = True

    # 4-6. Handle POST atomically under row lock so autosaves cannot race finalization
    if request.method == 'POST':
        with transaction.atomic():
            existing_submission = QuizSubmission.objects.filter(
                student=request.user,
                quiz=quiz
            ).first()
            if existing_submission:
                messages.warning(request, f"You have already submitted '{quiz.title}'.")
                return redirect('quiz_result', submission_id=existing_submission.id)

            attempt = QuizAttempt.objects.select_for_update().filter(
                student=request.user,
                quiz=quiz,
            ).first()

            if attempt and attempt.is_completed:
                messages.warning(request, f"You have already submitted '{quiz.title}'.")
                return redirect('student_dashboard')

            if not attempt:
                qids = list(quiz.questions.values_list('id', flat=True))
                random.shuffle(qids)
                calc_deadline = min(
                    timezone.now() + datetime.timedelta(minutes=quiz.time_limit_minutes),
                    quiz.deadline or (timezone.now() + datetime.timedelta(days=1))
                )
                attempt = QuizAttempt.objects.create(
                    student=request.user,
                    quiz=quiz,
                    deadline=calc_deadline,
                    question_order=qids,
                    saved_answers={},
                    locked_question_ids=[],
                    current_question_index=0
                )

            now = timezone.now()
            remaining_seconds = int((attempt.deadline - now).total_seconds())
            if remaining_seconds <= 0:
                return _finalize_quiz_submission(request, quiz, attempt, is_timeout=True)

            try:
                attempt.save_answers_from_post(request.POST)
            except ValidationError as exc:
                err_msg = exc.messages[0] if getattr(exc, 'messages', None) else "Invalid answer submission."
                messages.error(request, err_msg)
                request.session.pop(rendered_key, None)
                return redirect('take_quiz', quiz_id=quiz.id)

            action = request.POST.get('action', 'submit_all')
            if action == 'submit_all' or action == 'submit':
                return _finalize_quiz_submission(request, quiz, attempt, is_timeout=False)

            request.session.pop(rendered_key, None)
            return redirect('take_quiz', quiz_id=quiz.id)

    # 4. GET request: Fetch or create active attempt
    attempt = QuizAttempt.objects.filter(
        student=request.user,
        quiz=quiz,
    ).first()

    if attempt and attempt.is_completed:
        messages.warning(request, f"You have already submitted '{quiz.title}'.")
        return redirect('student_dashboard')

    if not attempt:
        qids = list(quiz.questions.values_list('id', flat=True))
        random.shuffle(qids)
        calc_deadline = min(
            timezone.now() + datetime.timedelta(minutes=quiz.time_limit_minutes),
            quiz.deadline or (timezone.now() + datetime.timedelta(days=1))
        )
        attempt = QuizAttempt.objects.create(
            student=request.user,
            quiz=quiz,
            deadline=calc_deadline,
            question_order=qids,
            saved_answers={},
            locked_question_ids=[],
            current_question_index=0
        )

    # 5. Timer expiration enforcement (Server-side)
    now = timezone.now()
    remaining_seconds = int((attempt.deadline - now).total_seconds())

    if remaining_seconds <= 0:
        return _finalize_quiz_submission(request, quiz, attempt, is_timeout=True)

    # 7. GET request: render the examination page

    questions_map = {q.id: q for q in quiz.questions.all()}
    ordered_qids = attempt.question_order or list(quiz.questions.values_list('id', flat=True))
    ordered_questions = [questions_map[qid] for qid in ordered_qids if qid in questions_map]
    if not ordered_questions:
        ordered_questions = list(quiz.questions.all())

    questions_with_status = []
    for q in ordered_questions:
        saved_ans = attempt.saved_answers.get(str(q.id), '')
        questions_with_status.append({
            'question': q,
            'is_locked': False,
            'saved_answer': saved_ans,
        })

    return render(request, 'quiz/take_quiz.html', {
        'quiz': quiz,
        'attempt': attempt,
        'questions_with_status': questions_with_status,
        'total_questions': len(questions_with_status),
        'remaining_seconds': max(0, remaining_seconds),
    })


@student_required
def save_quiz_progress(request, quiz_id):
    """
    CSRF-protected endpoint for saving in-progress quiz answers upon meaningful
    student input so answers are safely persisted before final submission.
    """
    if request.method != 'POST':
        return HttpResponseNotAllowed(['POST'])

    session_pin_key = f'pin_verified_quiz_{quiz_id}'
    legacy_pin_key = f'verified_quiz_{quiz_id}_user_{request.user.id}'
    if not request.session.get(session_pin_key) and not request.session.get(legacy_pin_key):
        return JsonResponse({'status': 'error', 'message': 'PIN verification required.'}, status=403)

    now = timezone.now()
    with transaction.atomic():
        quiz = get_object_or_404(
            Quiz.objects.select_related('subject').prefetch_related('sections'),
            id=quiz_id,
        )

        if not quiz.is_active:
            return JsonResponse({
                'status': 'error',
                'message': 'This quiz is currently inactive and no longer accepting answers.',
            }, status=403)

        is_eligible, denial_reason = quiz.check_student_access(request.user)
        if not is_eligible:
            AuditLog.objects.create(
                actor=request.user,
                actor_username=request.user.username,
                action='UNAUTHORIZED_ACCESS_ATTEMPT',
                ip_address=get_client_ip(request),
                device_id=get_or_create_device_id(request),
                quiz=quiz,
                status='DENIED',
                details=f"Unauthorized student quiz progress save blocked for '{quiz.title}': {denial_reason}",
            )
            return JsonResponse({
                'status': 'error',
                'message': denial_reason,
            }, status=403)

        if quiz.deadline and now > quiz.deadline:
            return JsonResponse({'status': 'error', 'message': 'Quiz deadline has passed.'}, status=400)

        attempt = QuizAttempt.objects.select_for_update().filter(
            student=request.user,
            quiz=quiz,
        ).first()
        if not attempt:
            return JsonResponse({'status': 'error', 'message': 'No active quiz attempt found.'}, status=404)

        if attempt.is_completed or QuizSubmission.objects.filter(student=request.user, quiz=quiz).exists():
            return JsonResponse({
                'status': 'error',
                'message': 'This quiz has already been submitted.',
            }, status=409)

        if attempt.deadline and now > attempt.deadline:
            return JsonResponse({'status': 'error', 'message': 'Attempt timer has expired.'}, status=400)

        try:
            attempt.save_answers_from_post(request.POST)
        except ValidationError as exc:
            err_msg = exc.messages[0] if getattr(exc, 'messages', None) else 'Invalid answer submission.'
            return JsonResponse({'status': 'error', 'message': err_msg}, status=400)

        saved_count = len(attempt.saved_answers or {})
        current_idx = attempt.current_question_index

    return JsonResponse({
        'status': 'saved',
        'saved_count': saved_count,
        'locked_question_ids': [],
        'current_question_index': current_idx,
    })


@student_required
def record_quiz_focus_event(request, quiz_id):
    """
    CSRF-protected endpoint for recording examination focus-loss monitoring events
    for the authenticated student's own active QuizAttempt.

    Enforces:
    - Student role, active PIN session verification, quiz eligibility, and active attempt ownership.
    - Strict UUID validation on client-provided `event_id` for idempotent deduplication.
    - Atomic row lock (`select_for_update`), duplicate check, per-attempt maximum cap
      (`limit_reached`), per-minute rate limit (`rate_limited`), and record creation inside
      a single `transaction.atomic()` block.
    - Strict separation: never writes to administrator SecurityLog or general AuditLog.
    """
    if request.method != 'POST':
        return HttpResponseNotAllowed(['POST'])

    session_pin_key = f'pin_verified_quiz_{quiz_id}'
    legacy_pin_key = f'verified_quiz_{quiz_id}_user_{request.user.id}'
    if not request.session.get(session_pin_key) and not request.session.get(legacy_pin_key):
        return JsonResponse({'status': 'error', 'recorded': False, 'message': 'PIN verification required.'}, status=403)

    # Parse JSON or form-encoded payload
    payload = {}
    content_type = (request.content_type or '').lower()
    if 'application/json' in content_type:
        try:
            raw_body = request.body.decode('utf-8') if request.body else '{}'
            parsed = json.loads(raw_body)
            if not isinstance(parsed, dict):
                return JsonResponse({'status': 'error', 'recorded': False, 'message': 'Invalid request payload.'}, status=400)
            payload = parsed
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            return JsonResponse({'status': 'error', 'recorded': False, 'message': 'Malformed JSON payload.'}, status=400)
    else:
        payload = request.POST

    raw_event_id = payload.get('event_id')
    if not isinstance(raw_event_id, str) or not raw_event_id.strip():
        return JsonResponse({'status': 'error', 'recorded': False, 'message': 'A valid event_id UUID is required.'}, status=400)

    cleaned_event_id = raw_event_id.strip()
    if len(cleaned_event_id) > 64:
        return JsonResponse({'status': 'error', 'recorded': False, 'message': 'Invalid event_id format.'}, status=400)
    try:
        canonical_event_id = str(uuid.UUID(cleaned_event_id))
    except (ValueError, AttributeError, TypeError):
        return JsonResponse({'status': 'error', 'recorded': False, 'message': 'Invalid event_id UUID.'}, status=400)

    raw_attempt_id = payload.get('attempt_id')
    parsed_attempt_id = None
    if raw_attempt_id is not None and str(raw_attempt_id).strip() != '':
        if isinstance(raw_attempt_id, bool):
            return JsonResponse({'status': 'error', 'recorded': False, 'message': 'Invalid attempt_id.'}, status=400)
        try:
            parsed_attempt_id = int(str(raw_attempt_id).strip())
            if parsed_attempt_id <= 0:
                raise ValueError('Non-positive attempt_id')
        except (ValueError, TypeError):
            return JsonResponse({'status': 'error', 'recorded': False, 'message': 'Invalid attempt_id.'}, status=400)

    now = timezone.now()
    with transaction.atomic():
        quiz = get_object_or_404(
            Quiz.objects.select_related('subject').prefetch_related('sections'),
            id=quiz_id,
        )

        if not quiz.is_active:
            return JsonResponse({
                'status': 'error',
                'recorded': False,
                'message': 'This quiz is currently inactive.',
            }, status=403)

        is_eligible, denial_reason = quiz.check_student_access(request.user)
        if not is_eligible:
            return JsonResponse({
                'status': 'error',
                'recorded': False,
                'message': denial_reason or 'You are not authorized to access this quiz.',
            }, status=403)

        if quiz.deadline and now > quiz.deadline:
            return JsonResponse({
                'status': 'expired',
                'recorded': False,
                'message': 'Quiz deadline has passed.',
            }, status=400)

        attempt = QuizAttempt.objects.select_for_update().filter(
            student=request.user,
            quiz=quiz,
        ).first()
        if not attempt:
            return JsonResponse({
                'status': 'error',
                'recorded': False,
                'message': 'No active quiz attempt found.',
            }, status=404)

        if parsed_attempt_id is not None and attempt.id != parsed_attempt_id:
            return JsonResponse({
                'status': 'error',
                'recorded': False,
                'message': 'Attempt reference does not match your active quiz attempt.',
            }, status=403)

        if attempt.is_completed or QuizSubmission.objects.filter(student=request.user, quiz=quiz).exists():
            return JsonResponse({
                'status': 'finalized',
                'recorded': False,
                'message': 'This quiz attempt has already been finalized.',
            }, status=409)

        if attempt.deadline and now > attempt.deadline:
            return JsonResponse({
                'status': 'expired',
                'recorded': False,
                'message': 'Attempt timer has expired.',
            }, status=400)

        # 1. Idempotent duplicate check first so legitimate retries always succeed
        existing_event = ExamFocusEvent.objects.filter(
            attempt=attempt,
            client_event_id=canonical_event_id,
        ).first()
        if existing_event is not None:
            return JsonResponse({
                'status': 'duplicate',
                'recorded': True,
                'event_id': canonical_event_id,
            }, status=200)

        # 2. Per-attempt maximum event cap
        total_events = ExamFocusEvent.objects.filter(attempt=attempt).count()
        if total_events >= ExamFocusEvent.MAX_EVENTS_PER_ATTEMPT:
            return JsonResponse({
                'status': 'limit_reached',
                'recorded': False,
                'message': 'Maximum focus-loss event limit reached for this attempt.',
            }, status=429)

        # 3. Per-attempt sliding-window rate limit
        window_start = now - datetime.timedelta(seconds=ExamFocusEvent.RATE_LIMIT_WINDOW_SECONDS)
        recent_events_qs = ExamFocusEvent.objects.filter(
            attempt=attempt,
            recorded_at__gte=window_start,
        ).order_by('recorded_at', 'id')
        if recent_events_qs.count() >= ExamFocusEvent.MAX_EVENTS_PER_MINUTE:
            oldest_recent = recent_events_qs.first()
            retry_after = ExamFocusEvent.RATE_LIMIT_WINDOW_SECONDS
            if oldest_recent is not None:
                elapsed = (now - oldest_recent.recorded_at).total_seconds()
                retry_after = max(1, int(ExamFocusEvent.RATE_LIMIT_WINDOW_SECONDS - elapsed) + 1)
            return JsonResponse({
                'status': 'rate_limited',
                'recorded': False,
                'retry_after_seconds': retry_after,
                'message': 'Focus-loss event rate limit temporarily reached. Please retry shortly.',
            }, status=429)

        # 4. Create the focus-loss activity record atomically
        try:
            with transaction.atomic():
                ExamFocusEvent.objects.create(
                    student=request.user,
                    quiz=quiz,
                    attempt=attempt,
                    client_event_id=canonical_event_id,
                )
        except IntegrityError:
            return JsonResponse({
                'status': 'duplicate',
                'recorded': True,
                'event_id': canonical_event_id,
            }, status=200)

    return JsonResponse({
        'status': 'recorded',
        'recorded': True,
        'event_id': canonical_event_id,
    }, status=201)


def _finalize_quiz_submission(request, quiz, attempt, is_timeout=False):
    """
    Helper to atomically lock the QuizAttempt, grade the latest persisted answers,
    record submission with DSA v2 signature, update attempt status, send notifications,
    and record audit log.
    """
    ip = get_client_ip(request)

    with transaction.atomic():
        locked_attempt = QuizAttempt.objects.select_for_update().get(pk=attempt.pk)

        existing_submission = QuizSubmission.objects.filter(
            student=request.user,
            quiz=quiz
        ).first()
        if existing_submission:
            if not locked_attempt.is_completed:
                locked_attempt.is_completed = True
                locked_attempt.save(update_fields=['is_completed'])
            return redirect('quiz_result', submission_id=existing_submission.id)

        if locked_attempt.is_completed:
            return redirect('student_dashboard')

        questions = quiz.questions.all()
        total_questions = questions.count()
        correct_count = 0
        saved_answers = dict(locked_attempt.saved_answers or {})

        for q in questions:
            ans = str(saved_answers.get(str(q.id), "")).strip()
            is_corr = False
            if q.question_type == 'ID':
                is_corr = bool(ans and ans.lower() == q.correct_answer.strip().lower())
            elif q.question_type == 'TF':
                is_corr = bool(ans and ans.capitalize() == q.correct_answer.strip().capitalize())
            else:  # MCQ
                is_corr = bool(ans and ans.upper() == q.correct_answer.strip().upper())

            if is_corr:
                correct_count += 1

        score = float(correct_count)
        percentage = round((score / total_questions) * 100.0, 2) if total_questions > 0 else 0.0

        submission = QuizSubmission(
            student=request.user,
            quiz=quiz,
            score=score,
            percentage=percentage,
            answers=saved_answers,
            signature_version=2,
            dsa_signature=""
        )
        submission.save()

        timestamp_str = submission.submitted_at.isoformat()
        submission.dsa_signature = generate_dsa_signature(
            student_username=request.user.username,
            quiz_id=quiz.id,
            score=score,
            percentage=percentage,
            timestamp_str=timestamp_str,
            answers=saved_answers,
            signature_version=2
        )
        submission.save(update_fields=['dsa_signature'])

        locked_attempt.is_completed = True
        locked_attempt.save(update_fields=['is_completed'])

        # Associate any focus-loss activity records from this attempt with the finalized submission
        ExamFocusEvent.objects.filter(
            attempt=locked_attempt,
            submission__isnull=True,
        ).update(submission=submission)

        action_type = 'EXAM_TIMEOUT_SUBMITTED' if is_timeout else 'EXAM_SUBMITTED'
        AuditLog.objects.create(
            actor=request.user,
            actor_username=request.user.username,
            action=action_type,
            ip_address=ip,
            quiz=quiz,
            submission=submission,
            status='SUBMITTED',
            details=f"Quiz completed ({'Automatic timeout' if is_timeout else 'Normal submit'}). Score: {score}/{total_questions} ({percentage}%)."
        )
        AuditLog.objects.create(
            actor=request.user,
            actor_username=request.user.username,
            action='DSA_SIGNATURE_GENERATED',
            ip_address=ip,
            quiz=quiz,
            submission=submission,
            status='SUCCESS',
            details=f"DSA v2 signature generated: {submission.dsa_signature[:16]}..."
        )

    # Invalidate session PIN flags
    session_pin_key = f'pin_verified_quiz_{quiz.id}'
    legacy_pin_key = f'verified_quiz_{quiz.id}_user_{request.user.id}'
    request.session.pop(session_pin_key, None)
    request.session.pop(legacy_pin_key, None)
    request.session.pop(f'quiz_{quiz.id}_rendered', None)

    # Dispatch email notifications
    notify_student_submission_confirmation(submission)
    notify_instructor_new_submission(submission)

    if is_timeout:
        messages.info(request, f"Time limit expired! Your answers for '{quiz.title}' were automatically submitted.")
    else:
        messages.success(request, f"Quiz '{quiz.title}' submitted successfully!")

    return redirect('quiz_result', submission_id=submission.id)


@student_required
def quiz_result(request, submission_id):
    """
    Displays the quiz results.
    Enforces results release gating: students only see scores and answer keys
    after the instructor explicitly releases results.
    """
    submission = get_object_or_404(
        QuizSubmission.objects.select_related('quiz', 'student'),
        id=submission_id
    )

    if submission.student != request.user:
        messages.error(request, "Access Denied: You cannot view another student's quiz results.")
        return redirect('student_dashboard')

    ip = get_client_ip(request)
    timestamp_str = submission.submitted_at.isoformat()
    has_sig = bool(submission.dsa_signature and submission.dsa_signature.strip())

    if not has_sig:
        is_dsa_valid = False
        dsa_status = 'UNSIGNED'
    else:
        is_dsa_valid = verify_dsa_signature(
            student_username=submission.student.username,
            quiz_id=submission.quiz.id,
            score=submission.score,
            percentage=submission.percentage,
            timestamp_str=timestamp_str,
            hex_signature=submission.dsa_signature,
            answers=submission.answers,
            signature_version=submission.signature_version
        )
        dsa_status = 'VERIFIED' if is_dsa_valid else 'TAMPERED'

        if is_dsa_valid:
            AuditLog.objects.create(
                actor=request.user,
                actor_username=request.user.username,
                action='DSA_VERIFY_SUCCESS',
                ip_address=ip,
                quiz=submission.quiz,
                submission=submission,
                status='VALID',
                details=f"DSA v{submission.signature_version} signature verified successfully."
            )
        else:
            AuditLog.objects.create(
                actor=request.user,
                actor_username=request.user.username,
                action='DSA_VERIFY_FAILED',
                ip_address=ip,
                quiz=submission.quiz,
                submission=submission,
                status='TAMPER_ALERT',
                details=f"DSA verification failed for submission ID {submission.id}!"
            )
            notify_instructor_dsa_failure(submission)

    # Respect Results Release status
    results_released = submission.quiz.results_released

    question_reviews = []
    if results_released:
        questions = submission.quiz.questions.all().order_by('id')
        submitted_answers = submission.answers or {}

        for q in questions:
            student_ans = submitted_answers.get(str(q.id), '')
            if q.question_type == 'ID':
                is_correct = bool(student_ans and student_ans.strip().lower() == q.correct_answer.strip().lower())
            elif q.question_type == 'TF':
                is_correct = bool(student_ans and student_ans.strip().capitalize() == q.correct_answer.strip().capitalize())
            else:  # MCQ
                is_correct = bool(student_ans and student_ans.strip().upper() == q.correct_answer.strip().upper())

            question_reviews.append({
                'question': q,
                'student_answer': student_ans,
                'is_correct': is_correct,
            })

    return render(request, 'quiz/quiz_result.html', {
        'submission': submission,
        'quiz': submission.quiz,
        'total_questions': submission.quiz.questions.count(),
        'is_dsa_valid': is_dsa_valid,
        'results_released': results_released,
        'question_reviews': question_reviews,
    })


@student_required
def student_profile(request):
    """
    Renders the student profile page, account security status, and completed exams history.
    """
    profile = (
        StudentProfile.objects.filter(user=request.user)
        .select_related('section')
        .prefetch_related('enrolled_subjects')
        .first()
    )
    if profile is None:
        default_student_id = (
            'N/A'
            if not StudentProfile.objects.filter(student_id='N/A').exists()
            else f'N/A-{request.user.id}'
        )
        profile = StudentProfile.objects.create(
            user=request.user,
            full_name=request.user.get_full_name() or request.user.username,
            student_id=default_student_id,
        )
    enrolled_subjects = profile.enrolled_subjects.filter(is_active=True).order_by('code', 'name')
    submissions = (
        QuizSubmission.objects.filter(student=request.user)
        .select_related('quiz', 'quiz__subject')
        .order_by('-submitted_at')
    )
    active_session = ActiveSession.objects.filter(user=request.user).first()

    return render(request, 'quiz/student_profile.html', {
        'profile': profile,
        'enrolled_subjects': enrolled_subjects,
        'submissions': submissions,
        'active_session': active_session,
    })


# ==============================================================================
# Instructor Views & Management
# ==============================================================================

def _get_instructor_assigned_subjects(user):
    """
    Returns active Subject queryset assigned to an approved instructor user.
    """
    try:
        profile = user.instructor_profile
    except (AttributeError, InstructorProfile.DoesNotExist):
        return Subject.objects.none()
    if not profile or not profile.is_authorized():
        return Subject.objects.none()
    return Subject.objects.filter(
        is_active=True,
        instructors=profile,
    ).order_by('code', 'name')


def _is_instructor_authorized_for_quiz(user, quiz):
    """
    Verifies that `user` owns `quiz` AND, if `quiz.subject_id` is set,
    that `quiz.subject` is active and assigned to `user`'s approved InstructorProfile.
    """
    if quiz.created_by_id != user.id:
        return False
    if quiz.subject_id is not None:
        if not quiz.subject or not quiz.subject.is_active:
            return False
        if not _get_instructor_assigned_subjects(user).filter(pk=quiz.subject_id).exists():
            return False
    return True


def _filter_authorized_quiz_submissions(quiz, submissions_qs):
    """
    Filters a QuizSubmission queryset so an instructor only views submissions from
    students within the quiz's authorized subject and sections (when restricted).
    Unrestricted quizzes (no subject and no sections) return all submissions.
    """
    if quiz.subject_id is not None:
        submissions_qs = submissions_qs.filter(
            student__student_profile__enrolled_subjects=quiz.subject,
        )
    if quiz.sections.exists():
        active_sections = quiz.sections.filter(is_active=True)
        submissions_qs = submissions_qs.filter(
            student__student_profile__section__in=active_sections,
        )
    return submissions_qs.distinct()


_CSV_FORMULA_PREFIXES = ('=', '+', '-', '@', '\t', '\r')


def _sanitize_csv_cell(value):
    """
    Protects exported CSV cells against spreadsheet formula injection
    (Excel, LibreOffice Calc, Google Sheets) by prefixing cells starting
    with formula triggers (=, +, -, @) or leading control characters
    (even when preceded by whitespace such as spaces, tabs, CR, or LF)
    with a single quote.
    """
    if value is None:
        return ''
    text = str(value)
    stripped = text.lstrip()
    if text.startswith(_CSV_FORMULA_PREFIXES) or stripped.startswith(('=', '+', '-', '@')):
        return f"'{text}"
    return text


def _sanitize_filename_segment(value, fallback='all'):
    cleaned = re.sub(r'[^A-Za-z0-9_-]+', '_', str(value or '').strip()).strip('_')
    return cleaned[:48] if cleaned else fallback


def _build_instructor_student_directory(user, subject_param='', section_param='', query=''):
    """
    Builds the authorized, filtered, Subject -> Section grouped student directory
    for an approved instructor. Reused by both the HTML My Students page and the
    CSV export endpoint so both enforce identical server-side permissions and filters.
    """
    assigned_subjects = _get_instructor_assigned_subjects(user)
    available_subjects = list(assigned_subjects)
    assigned_subjects_by_id = {subj.id: subj for subj in available_subjects}

    base_students_qs = (
        StudentProfile.objects.filter(
            enrolled_subjects__in=assigned_subjects,
            user__is_active=True,
            user__groups__name='Student',
        )
        .select_related('user', 'section')
        .prefetch_related('enrolled_subjects')
        .distinct()
    )

    available_sections = list(
        Section.objects.filter(students__in=base_students_qs)
        .distinct()
        .order_by('name', 'academic_year')
    )
    available_sections_by_id = {sec.id: sec for sec in available_sections}
    has_unassigned_section = base_students_qs.filter(section__isnull=True).exists()
    total_authorized_students = base_students_qs.count()

    # Validate subject filter strictly against the instructor's assigned subjects
    raw_subject = (subject_param or '').strip()
    selected_subject = None
    selected_subject_id = ''
    subject_filter_invalid = False
    if raw_subject:
        try:
            parsed_subject_id = int(raw_subject)
        except (TypeError, ValueError):
            parsed_subject_id = None
        if parsed_subject_id in assigned_subjects_by_id:
            selected_subject = assigned_subjects_by_id[parsed_subject_id]
            selected_subject_id = str(selected_subject.id)
            filtered_subjects = [selected_subject]
        else:
            subject_filter_invalid = True
            filtered_subjects = []
    else:
        filtered_subjects = available_subjects

    # Validate section filter strictly against sections relevant to authorized students
    raw_section = (section_param or '').strip()
    selected_section = None
    selected_section_value = ''
    section_filter_invalid = False
    if raw_section:
        if raw_section.lower() == 'unassigned':
            selected_section_value = 'unassigned'
        else:
            try:
                parsed_section_id = int(raw_section)
            except (TypeError, ValueError):
                parsed_section_id = None
            if parsed_section_id in available_sections_by_id:
                selected_section = available_sections_by_id[parsed_section_id]
                selected_section_value = str(selected_section.id)
            else:
                section_filter_invalid = True

    search_query = (query or '').strip()
    has_active_filters = bool(raw_subject or raw_section or search_query)

    filtered_subject_ids = [subj.id for subj in filtered_subjects]
    if not filtered_subject_ids or subject_filter_invalid or section_filter_invalid:
        matching_students = []
    else:
        students_qs = (
            StudentProfile.objects.filter(
                enrolled_subjects__id__in=filtered_subject_ids,
                user__is_active=True,
                user__groups__name='Student',
            )
            .select_related('user', 'section')
            .prefetch_related('enrolled_subjects')
            .distinct()
            .order_by('full_name', 'student_id', 'id')
        )
        if selected_section_value == 'unassigned':
            students_qs = students_qs.filter(section__isnull=True)
        elif selected_section is not None:
            students_qs = students_qs.filter(section_id=selected_section.id)

        if search_query:
            students_qs = students_qs.filter(
                models.Q(full_name__icontains=search_query)
                | models.Q(student_id__icontains=search_query)
            )

        matching_students = list(students_qs)

    # Index each matching student's prefetched enrolled subject IDs without extra queries
    student_subject_ids = {
        stu.id: {subj.id for subj in stu.enrolled_subjects.all()}
        for stu in matching_students
    }

    subject_groups = []
    for subj in filtered_subjects:
        seen_profile_ids = set()
        sections_map = {}

        for stu in matching_students:
            if subj.id not in student_subject_ids.get(stu.id, ()):
                continue
            if stu.id in seen_profile_ids:
                continue
            seen_profile_ids.add(stu.id)

            sec = stu.section
            if sec is not None:
                sec_key = (0, sec.name.lower(), (sec.academic_year or '').lower(), sec.id)
                sec_name = sec.name
                academic_year = sec.academic_year or ''
                is_active = sec.is_active
            else:
                sec_key = (1, '', '', 0)
                sec_name = 'Unassigned Section'
                academic_year = ''
                is_active = None

            if sec_key not in sections_map:
                sections_map[sec_key] = {
                    'section': sec,
                    'section_name': sec_name,
                    'academic_year': academic_year,
                    'is_active': is_active,
                    'students': [],
                }
            sections_map[sec_key]['students'].append(stu)

        section_groups = []
        for sec_key in sorted(sections_map.keys()):
            group_data = sections_map[sec_key]
            group_data['students'].sort(
                key=lambda s: (s.full_name.lower(), s.student_id.lower(), s.id)
            )
            group_data['student_count'] = len(group_data['students'])
            section_groups.append(group_data)

        # Hide empty subjects when a search/section filter is active, or when the instructor
        # has zero enrolled students across all assigned subjects (top-level empty state handles that).
        if section_groups or (
            not search_query
            and not raw_section
            and total_authorized_students > 0
        ):
            subject_groups.append({
                'subject': subj,
                'sections': section_groups,
                'total_students': len(seen_profile_ids),
            })

    total_distinct_students = len({stu.id for stu in matching_students})
    total_enrollments_shown = sum(group['total_students'] for group in subject_groups)

    export_params = {}
    if raw_subject:
        export_params['subject'] = raw_subject
    if raw_section:
        export_params['section'] = raw_section
    if search_query:
        export_params['q'] = search_query

    return {
        'assigned_subjects': available_subjects,
        'available_sections': available_sections,
        'has_unassigned_section': has_unassigned_section,
        'subject_groups': subject_groups,
        'selected_subject': selected_subject,
        'selected_subject_id': selected_subject_id,
        'selected_section': selected_section,
        'selected_section_value': selected_section_value,
        'search_query': search_query,
        'has_active_filters': has_active_filters,
        'total_assigned_subjects': len(available_subjects),
        'total_authorized_students': total_authorized_students,
        'total_distinct_students': total_distinct_students,
        'total_enrollments_shown': total_enrollments_shown,
        'export_query_string': urlencode(export_params),
    }


@instructor_required
def instructor_my_students(request):
    """
    Dedicated My Students directory for approved instructors.
    Automatically organizes enrolled students in assigned subjects by Subject -> Section
    with search, subject/section filters, distinct counts, and CSV export support.
    """
    directory = _build_instructor_student_directory(
        user=request.user,
        subject_param=request.GET.get('subject', ''),
        section_param=request.GET.get('section', ''),
        query=request.GET.get('q', ''),
    )
    directory['instructor_profile'] = request.user.instructor_profile
    return render(request, 'quiz/instructor_my_students.html', directory)


@instructor_required
def export_instructor_students(request):
    """
    Exports the instructor's authorized My Students directory as a CSV file
    (UTF-8 with BOM for Excel compatibility and formula-injection protection),
    respecting active subject, section, and search filters.
    """
    directory = _build_instructor_student_directory(
        user=request.user,
        subject_param=request.GET.get('subject', ''),
        section_param=request.GET.get('section', ''),
        query=request.GET.get('q', ''),
    )

    filename_parts = ['my_students']
    if directory['selected_subject'] is not None:
        filename_parts.append(_sanitize_filename_segment(directory['selected_subject'].code, 'subject'))
    if directory['selected_section_value'] == 'unassigned':
        filename_parts.append('unassigned_section')
    elif directory['selected_section'] is not None:
        filename_parts.append(_sanitize_filename_segment(directory['selected_section'].name, 'section'))
    filename = f"{'_'.join(filename_parts)}.csv"

    response = HttpResponse(content_type='text/csv; charset=utf-8')
    response['Content-Disposition'] = f'attachment; filename="{filename}"'
    response.write('\ufeff')  # UTF-8 BOM for Microsoft Excel

    writer = csv.writer(response)
    writer.writerow([
        'Student Name',
        'Student ID',
        'Subject Code',
        'Subject Name',
        'Section',
        'Academic Year',
    ])

    for subject_group in directory['subject_groups']:
        subj = subject_group['subject']
        for section_group in subject_group['sections']:
            sec = section_group['section']
            if sec is None:
                section_label = 'Unassigned'
                academic_year = ''
            else:
                section_label = sec.name if sec.is_active else f"{sec.name} (Inactive)"
                academic_year = sec.academic_year or ''

            for stu in section_group['students']:
                writer.writerow([
                    _sanitize_csv_cell(stu.full_name),
                    _sanitize_csv_cell(stu.student_id),
                    _sanitize_csv_cell(subj.code),
                    _sanitize_csv_cell(subj.name),
                    _sanitize_csv_cell(section_label),
                    _sanitize_csv_cell(academic_year),
                ])

    return response


@instructor_required
def instructor_dashboard(request):
    assigned_subjects = _get_instructor_assigned_subjects(request.user)
    quizzes = (
        Quiz.objects.filter(created_by=request.user)
        .filter(models.Q(subject__isnull=True) | models.Q(subject__in=assigned_subjects))
        .select_related('subject')
        .prefetch_related('sections')
        .order_by('-created_at')
    )
    authorized_students = (
        StudentProfile.objects.filter(
            enrolled_subjects__in=assigned_subjects,
            user__is_active=True,
        )
        .select_related('user', 'section')
        .prefetch_related('enrolled_subjects')
        .distinct()
        .order_by('full_name')
    )

    is_admin = request.user.groups.filter(name='Administrator').exists() or request.user.is_superuser

    return render(request, 'quiz/instructor_dashboard.html', {
        'quizzes': quizzes,
        'assigned_subjects': assigned_subjects,
        'authorized_students': authorized_students,
        'is_administrator': is_admin,
    })


@instructor_required
def toggle_quiz_status(request, quiz_id):
    """
    Toggles a quiz between Active (visible to students) and Inactive.
    """
    quiz = get_object_or_404(Quiz.objects.select_related('subject'), id=quiz_id)
    if not _is_instructor_authorized_for_quiz(request.user, quiz):
        return render(request, 'quiz/403.html', {'required_roles': ['Quiz Owner']}, status=403)

    if request.method == 'POST':
        if not quiz.is_active:
            assigned_subjects = _get_instructor_assigned_subjects(request.user)
            if (
                quiz.subject_id is None
                or not quiz.subject
                or not quiz.subject.is_active
                or not assigned_subjects.filter(pk=quiz.subject_id).exists()
            ):
                messages.error(
                    request,
                    "Cannot activate this quiz. An active subject assigned to your instructor account is required before publishing."
                )
                return redirect('instructor_dashboard')

        quiz.is_active = not quiz.is_active
        quiz.save(update_fields=['is_active'])

        AuditLog.objects.create(
            actor=request.user,
            actor_username=request.user.username,
            action='QUIZ_STATUS_TOGGLED',
            ip_address=get_client_ip(request),
            quiz=quiz,
            status='UPDATED',
            details=f"Quiz '{quiz.title}' set to {'Active' if quiz.is_active else 'Inactive'}."
        )
        messages.success(request, f"Quiz '{quiz.title}' is now {'Active' if quiz.is_active else 'Inactive'}.")

    return redirect('instructor_dashboard')


@instructor_required
def toggle_quiz_results(request, quiz_id):
    """
    Toggles whether quiz results, scores, and answer reviews are released to students.
    """
    quiz = get_object_or_404(Quiz.objects.select_related('subject'), id=quiz_id)
    if not _is_instructor_authorized_for_quiz(request.user, quiz):
        return render(request, 'quiz/403.html', {'required_roles': ['Quiz Owner']}, status=403)

    if request.method == 'POST':
        quiz.results_released = not quiz.results_released
        quiz.save(update_fields=['results_released'])

        action_name = 'RESULTS_RELEASED' if quiz.results_released else 'RESULTS_HIDDEN'
        AuditLog.objects.create(
            actor=request.user,
            actor_username=request.user.username,
            action=action_name,
            ip_address=get_client_ip(request),
            quiz=quiz,
            status='UPDATED',
            details=f"Results for '{quiz.title}' were {'Released' if quiz.results_released else 'Hidden'}."
        )

        if quiz.results_released:
            notify_students_results_released(quiz)
            messages.success(request, f"Results for '{quiz.title}' released! Students have been notified.")
        else:
            messages.info(request, f"Results for '{quiz.title}' are now hidden from students.")

    return redirect('instructor_dashboard')


@instructor_required
def instructor_quiz_results(request, quiz_id):
    """
    Displays the quiz results, detailed analytics, most frequently missed questions,
    and individual student submission records with DSA verification.
    """
    quiz = get_object_or_404(
        Quiz.objects.select_related('subject').prefetch_related('sections'),
        id=quiz_id,
    )

    if not _is_instructor_authorized_for_quiz(request.user, quiz):
        return render(request, 'quiz/403.html', {'required_roles': ['Quiz Owner']}, status=403)

    submissions = list(
        _filter_authorized_quiz_submissions(
            quiz,
            QuizSubmission.objects.filter(quiz=quiz).select_related(
                'student',
                'student__student_profile',
                'student__student_profile__section',
            ),
        ).order_by('-submitted_at')
    )

    sub_ids = [sub.id for sub in submissions]
    student_ids = [sub.student_id for sub in submissions]
    focus_counts_by_sub_id = {
        row['submission_id']: row['total']
        for row in ExamFocusEvent.objects.filter(
            quiz=quiz,
            submission_id__in=sub_ids,
        ).values('submission_id').annotate(total=models.Count('id'))
    }
    unlinked_focus_counts_by_student = {
        row['student_id']: row['total']
        for row in ExamFocusEvent.objects.filter(
            quiz=quiz,
            submission__isnull=True,
            attempt__quiz=quiz,
            student_id__in=student_ids,
        ).values('student_id').annotate(total=models.Count('id'))
    }

    submissions_with_status = []
    for sub in submissions:
        timestamp_str = sub.submitted_at.isoformat()
        has_sig = bool(sub.dsa_signature and sub.dsa_signature.strip())
        if not has_sig:
            is_valid = False
            dsa_status = 'UNSIGNED'
        else:
            is_valid = verify_dsa_signature(
                student_username=sub.student.username,
                quiz_id=quiz.id,
                score=sub.score,
                percentage=sub.percentage,
                timestamp_str=timestamp_str,
                hex_signature=sub.dsa_signature,
                answers=sub.answers,
                signature_version=sub.signature_version
            )
            dsa_status = 'VERIFIED' if is_valid else 'TAMPERED'

        focus_event_count = (
            focus_counts_by_sub_id.get(sub.id, 0)
            + unlinked_focus_counts_by_student.get(sub.student_id, 0)
        )

        submissions_with_status.append({
            'submission': sub,
            'is_dsa_valid': is_valid,
            'dsa_status': dsa_status,
            'focus_event_count': focus_event_count,
        })

    total_submissions = len(submissions_with_status)
    unique_students = len(set(sub['submission'].student_id for sub in submissions_with_status))
    questions = quiz.questions.all().order_by('id')
    total_questions = questions.count()

    if total_submissions > 0:
        percentages = [s['submission'].percentage for s in submissions_with_status]
        avg_percentage = round(sum(percentages) / total_submissions, 1)
        pass_count = sum(1 for s in submissions_with_status if s['submission'].is_passed)
        fail_count = total_submissions - pass_count
        pass_rate = round((pass_count / total_submissions) * 100.0, 1)
        fail_rate = round((fail_count / total_submissions) * 100.0, 1)
        highest_score = max(percentages)
        lowest_score = min(percentages)

        # Analysis of most frequently answered incorrectly questions
        question_stats = []
        for q in questions:
            incorrect_count = 0
            for s in submissions_with_status:
                ans = s['submission'].answers.get(str(q.id), '')
                is_corr = False
                if q.question_type == 'ID':
                    is_corr = bool(ans and ans.strip().lower() == q.correct_answer.strip().lower())
                elif q.question_type == 'TF':
                    is_corr = bool(ans and ans.strip().capitalize() == q.correct_answer.strip().capitalize())
                else:  # MCQ
                    is_corr = bool(ans and ans.strip().upper() == q.correct_answer.strip().upper())
                if not is_corr:
                    incorrect_count += 1

            error_rate = round((incorrect_count / total_submissions) * 100.0, 1)
            question_stats.append({
                'question': q,
                'incorrect_count': incorrect_count,
                'error_rate': error_rate
            })

        # Sort top missed questions descending
        question_stats.sort(key=lambda x: x['error_rate'], reverse=True)
        top_missed_questions = [qs for qs in question_stats if qs['incorrect_count'] > 0][:5]

    else:
        avg_percentage = None
        pass_rate = None
        fail_rate = None
        highest_score = None
        lowest_score = None
        top_missed_questions = []

    AuditLog.objects.create(
        actor=request.user,
        actor_username=request.user.username,
        action='QUIZ_EDITED',
        ip_address=get_client_ip(request),
        quiz=quiz,
        status='VIEWED',
        details=f"Instructor viewed results dashboard for '{quiz.title}'."
    )

    return render(request, 'quiz/instructor_quiz_results.html', {
        'quiz': quiz,
        'submissions_with_status': submissions_with_status,
        'total_submissions': total_submissions,
        'unique_students': unique_students,
        'total_questions': total_questions,
        'avg_percentage': avg_percentage,
        'pass_rate': pass_rate,
        'fail_rate': fail_rate,
        'highest_score': highest_score,
        'lowest_score': lowest_score,
        'top_missed_questions': top_missed_questions,
    })


@instructor_required
def export_quiz_results(request, quiz_id):
    """
    Exports quiz results to CSV (Excel-compatible with UTF-8 BOM).
    Restricted to the instructor who owns the quiz.
    """
    quiz = get_object_or_404(
        Quiz.objects.select_related('subject').prefetch_related('sections'),
        id=quiz_id,
    )
    if not _is_instructor_authorized_for_quiz(request.user, quiz):
        return render(request, 'quiz/403.html', {'required_roles': ['Quiz Owner']}, status=403)

    submissions = _filter_authorized_quiz_submissions(
        quiz,
        QuizSubmission.objects.filter(quiz=quiz).select_related(
            'student',
            'student__student_profile',
            'student__student_profile__section',
        ),
    ).order_by('-submitted_at')

    response = HttpResponse(content_type='text/csv; charset=utf-8')
    response['Content-Disposition'] = f'attachment; filename="{quiz.title.replace(" ", "_")}_results.csv"'
    response.write('\ufeff')  # UTF-8 BOM for Microsoft Excel

    writer = csv.writer(response)
    writer.writerow([
        'Student Full Name',
        'Student ID',
        'Username',
        'Quiz Title',
        'Score',
        'Total Questions',
        'Percentage (%)',
        'Passing Grade (%)',
        'Result',
        'Submission Timestamp (UTC)',
        'Signature Version',
        'DSA Verification Status'
    ])

    total_q = quiz.questions.count()

    for sub in submissions:
        prof = getattr(sub.student, 'student_profile', None)
        full_name = prof.full_name if prof else sub.student.get_full_name() or sub.student.username
        student_id_val = prof.student_id if prof else 'N/A'

        timestamp_str = sub.submitted_at.isoformat()
        has_sig = bool(sub.dsa_signature and sub.dsa_signature.strip())
        if not has_sig:
            sig_status_str = "UNSIGNED / UNVERIFIED"
        else:
            is_valid = verify_dsa_signature(
                student_username=sub.student.username,
                quiz_id=quiz.id,
                score=sub.score,
                percentage=sub.percentage,
                timestamp_str=timestamp_str,
                hex_signature=sub.dsa_signature,
                answers=sub.answers,
                signature_version=sub.signature_version
            )
            sig_status_str = "VERIFIED" if is_valid else "TAMPERED / INVALID"

        writer.writerow([
            full_name,
            student_id_val,
            sub.student.username,
            quiz.title,
            sub.score,
            total_q,
            f"{sub.percentage:.2f}",
            f"{quiz.passing_percentage:.2f}",
            "PASSED" if sub.is_passed else "FAILED",
            sub.submitted_at.strftime("%Y-%m-%d %H:%M:%S"),
            f"Version {sub.signature_version}",
            sig_status_str
        ])

    AuditLog.objects.create(
        actor=request.user,
        actor_username=request.user.username,
        action='RESULTS_EXPORTED',
        ip_address=get_client_ip(request),
        quiz=quiz,
        status='EXPORTED',
        details=f"Exported {submissions.count()} submission records for '{quiz.title}' to CSV."
    )

    return response


@instructor_required
def instructor_submission_detail(request, submission_id):
    """
    Renders individual student submission review for instructors with DSA verification.
    """
    submission = get_object_or_404(
        QuizSubmission.objects.select_related(
            'quiz',
            'quiz__subject',
            'student',
            'student__student_profile',
            'student__student_profile__section',
        ),
        id=submission_id
    )

    if not _is_instructor_authorized_for_quiz(request.user, submission.quiz):
        return render(request, 'quiz/403.html', {'required_roles': ['Quiz Owner']}, status=403)

    if (
        (submission.quiz.subject_id is not None or submission.quiz.sections.exists())
        and not submission.quiz.is_student_eligible(submission.student)
    ):
        return render(
            request,
            'quiz/403.html',
            {'required_roles': ['Authorized Subject / Section Instructor']},
            status=403,
        )

    timestamp_str = submission.submitted_at.isoformat()
    has_sig = bool(submission.dsa_signature and submission.dsa_signature.strip())
    if not has_sig:
        is_dsa_valid = False
        dsa_status = 'UNSIGNED'
    else:
        is_dsa_valid = verify_dsa_signature(
            student_username=submission.student.username,
            quiz_id=submission.quiz.id,
            score=submission.score,
            percentage=submission.percentage,
            timestamp_str=timestamp_str,
            hex_signature=submission.dsa_signature,
            answers=submission.answers,
            signature_version=submission.signature_version
        )
        dsa_status = 'VERIFIED' if is_dsa_valid else 'TAMPERED'

    questions = submission.quiz.questions.all().order_by('id')
    total_questions = questions.count()
    submitted_answers = submission.answers or {}

    question_reviews = []
    for q in questions:
        student_ans = submitted_answers.get(str(q.id), '')
        if q.question_type == 'ID':
            is_correct = bool(student_ans and student_ans.strip().lower() == q.correct_answer.strip().lower())
        elif q.question_type == 'TF':
            is_correct = bool(student_ans and student_ans.strip().capitalize() == q.correct_answer.strip().capitalize())
        else:  # MCQ
            is_correct = bool(student_ans and student_ans.strip().upper() == q.correct_answer.strip().upper())

        question_reviews.append({
            'question': q,
            'student_answer': student_ans,
            'is_correct': is_correct,
        })

    focus_events = list(
        ExamFocusEvent.objects.filter(
            quiz=submission.quiz,
            student=submission.student,
        ).filter(
            models.Q(submission=submission)
            | models.Q(
                submission__isnull=True,
                attempt__student=submission.student,
                attempt__quiz=submission.quiz,
            )
        ).order_by('recorded_at', 'id')
    )

    return render(request, 'quiz/instructor_submission_detail.html', {
        'submission': submission,
        'quiz': submission.quiz,
        'student': submission.student,
        'question_reviews': question_reviews,
        'total_questions': total_questions,
        'is_dsa_valid': is_dsa_valid,
        'dsa_status': dsa_status,
        'focus_events': focus_events,
        'focus_event_count': len(focus_events),
    })


_PAREN_IP_RE = re.compile(
    r'\s*\(\s*IP(?:\s+address)?(?:\s*[:=](?!:)\s*|\s+)([^)\s]+)\s*\)',
    re.IGNORECASE,
)
_FROM_IP_RE = re.compile(
    r'\s+from\s+IP(?:\s+address)?(?:\s*[:=](?!:)\s*|\s+)([^\s,;()]+)',
    re.IGNORECASE,
)
_LABELED_IP_RE = re.compile(
    r'\bIP(?:\s+address)?\s*[:=](?!:)\s*([^\s,;()]+)',
    re.IGNORECASE,
)
_IPV4_CANDIDATE_RE = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b'
)
_IPV6_CANDIDATE_RE = re.compile(
    r'(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:%\w+)?(?![0-9A-Fa-f:])'
)


def _is_ip_literal_or_placeholder(token):
    cleaned = token.strip().strip('[]')
    if cleaned.lower() in ('none', 'unknown'):
        return True
    try:
        ipaddress.ip_address(cleaned.split('%', 1)[0])
        return True
    except ValueError:
        return False


def _replace_ip_phrase_preserving_punctuation(match):
    raw_token = match.group(1)
    trimmed = raw_token.rstrip('.,;:')
    trailing = raw_token[len(trimmed):]
    if _is_ip_literal_or_placeholder(trimmed):
        return trailing
    return match.group(0)


def _strip_ip_from_audit_details(details):
    """
    Display-only sanitizer for Administrator Security Logs that removes
    embedded IP address references from AuditLog.details (including historical
    records) without modifying stored database records or unrelated details.
    """
    if not details:
        return ''
    text = str(details)

    text = _PAREN_IP_RE.sub(
        lambda m: '' if _is_ip_literal_or_placeholder(m.group(1).rstrip('.,;:')) else m.group(0),
        text,
    )
    text = _FROM_IP_RE.sub(_replace_ip_phrase_preserving_punctuation, text)
    text = _LABELED_IP_RE.sub(_replace_ip_phrase_preserving_punctuation, text)
    text = _IPV4_CANDIDATE_RE.sub(
        lambda m: '' if _is_ip_literal_or_placeholder(m.group(0)) else m.group(0),
        text,
    )
    text = _IPV6_CANDIDATE_RE.sub(
        lambda m: '' if _is_ip_literal_or_placeholder(m.group(0)) else m.group(0),
        text,
    )

    text = re.sub(r'\s{2,}', ' ', text)
    text = re.sub(r'\s+([.,;:])', r'\1', text)
    return text.strip()


@admin_required
def security_logs(request):
    """
    Displays the centralized system audit trail and login monitoring events.
    Restricted strictly to system Administrators.
    Ordinary instructors and students are denied access with HTTP 403.
    """
    audit_records = list(
        AuditLog.objects.select_related('quiz', 'actor').order_by('-timestamp')[:200]
    )
    for record in audit_records:
        record.display_details = _strip_ip_from_audit_details(record.details)
    security_records = SecurityLog.objects.order_by('-timestamp')[:200]

    return render(request, 'quiz/security_logs.html', {
        'audit_records': audit_records,
        'security_records': security_records,
    })


# ==============================================================================
# Quiz Management (Create & Edit)
# ==============================================================================

def _parse_indexed_questions(post_data):
    questions = []
    indices = set()
    for key in post_data.keys():
        if key.startswith('question_text_'):
            parts = key.split('_')
            if len(parts) >= 3 and parts[-1].isdigit():
                indices.add(int(parts[-1]))

    for idx in sorted(indices):
        qid = post_data.get(f'question_id_{idx}') or post_data.get(f'id_{idx}')
        try:
            qid = int(qid) if qid is not None else None
        except (ValueError, TypeError):
            qid = None

        questions.append({
            'id': qid,
            'question_text': post_data.get(f'question_text_{idx}', ''),
            'question_type': post_data.get(f'question_type_{idx}', 'MCQ'),
            'option_a': post_data.get(f'option_a_{idx}', ''),
            'option_b': post_data.get(f'option_b_{idx}', ''),
            'option_c': post_data.get(f'option_c_{idx}', ''),
            'option_d': post_data.get(f'option_d_{idx}', ''),
            'correct_answer': post_data.get(f'correct_answer_{idx}', '')
        })

    return questions


@instructor_required
def create_quiz(request):
    """
    Creates a new quiz with atomic transaction and validation.
    """
    assigned_subjects = _get_instructor_assigned_subjects(request.user)

    if request.method == 'POST':
        raw_subject = request.POST.get('subject', '').strip()
        if raw_subject:
            if not raw_subject.isdigit() or not assigned_subjects.filter(pk=int(raw_subject)).exists():
                AuditLog.objects.create(
                    actor=request.user,
                    actor_username=request.user.username,
                    action='UNAUTHORIZED_ACCESS_ATTEMPT',
                    ip_address=get_client_ip(request),
                    device_id=get_or_create_device_id(request),
                    status='DENIED',
                    details=(
                        f"Instructor '{request.user.username}' attempted to create a quiz "
                        f"for unauthorized subject ID '{raw_subject}'."
                    ),
                )
                return render(
                    request,
                    'quiz/403.html',
                    {
                        'required_roles': ['Assigned Subject Instructor'],
                        'error_message': 'Access Denied: You are not authorized to create quizzes for the selected subject.',
                    },
                    status=403,
                )

        form = QuizForm(request.POST, instructor=request.user)
        questions_json = request.POST.get('questions_data')
        raw_questions = []
        if questions_json:
            try:
                raw_questions = json.loads(questions_json)
            except (json.JSONDecodeError, TypeError):
                messages.error(request, "Invalid questions format submitted.")
        else:
            raw_questions = _parse_indexed_questions(request.POST)

        validated_questions, question_errors = validate_questions_data(raw_questions)

        if form.is_valid() and not question_errors:
            try:
                with transaction.atomic():
                    quiz = form.save(commit=False)
                    quiz.created_by = request.user
                    quiz.save()
                    form.save_m2m()

                    for q_data in validated_questions:
                        Question.objects.create(
                            quiz=quiz,
                            question_text=q_data['question_text'],
                            question_type=q_data['question_type'],
                            option_a=q_data.get('option_a'),
                            option_b=q_data.get('option_b'),
                            option_c=q_data.get('option_c'),
                            option_d=q_data.get('option_d'),
                            correct_answer=q_data['correct_answer']
                        )

                    AuditLog.objects.create(
                        actor=request.user,
                        actor_username=request.user.username,
                        action='QUIZ_CREATED',
                        ip_address=get_client_ip(request),
                        quiz=quiz,
                        status='CREATED',
                        details=f"Quiz '{quiz.title}' created with {len(validated_questions)} question(s)."
                    )

                messages.success(
                    request,
                    f"Quiz '{quiz.title}' with {len(validated_questions)} question(s) was created successfully!"
                )
                return redirect('instructor_dashboard')

            except Exception as e:
                messages.error(
                    request,
                    f"An error occurred while saving the quiz: {str(e)}. All changes have been rolled back."
                )
        else:
            for err in question_errors:
                messages.error(request, err)

    else:
        initial_pin = generate_secure_pin()
        form = QuizForm(
            initial={
                'access_pin': initial_pin,
                'time_limit_minutes': 15,
                'passing_percentage': 50.0,
                'is_active': True,
            },
            instructor=request.user,
        )
        raw_questions = []

    return render(request, 'quiz/create_quiz.html', {
        'form': form,
        'assigned_subjects': assigned_subjects,
        'existing_questions_json': json.dumps(raw_questions) if raw_questions else '[]'
    })


@instructor_required
def edit_quiz(request, quiz_id):
    """
    Allows instructors to edit an existing quiz and questions with ownership check.
    """
    quiz = get_object_or_404(
        Quiz.objects.select_related('subject').prefetch_related('sections'),
        id=quiz_id,
    )

    if not _is_instructor_authorized_for_quiz(request.user, quiz):
        return render(request, 'quiz/403.html', {'required_roles': ['Quiz Owner']}, status=403)

    assigned_subjects = _get_instructor_assigned_subjects(request.user)

    if request.method == 'POST':
        raw_subject = request.POST.get('subject', '').strip()
        if raw_subject:
            if not raw_subject.isdigit() or not assigned_subjects.filter(pk=int(raw_subject)).exists():
                AuditLog.objects.create(
                    actor=request.user,
                    actor_username=request.user.username,
                    action='UNAUTHORIZED_ACCESS_ATTEMPT',
                    ip_address=get_client_ip(request),
                    device_id=get_or_create_device_id(request),
                    quiz=quiz,
                    status='DENIED',
                    details=(
                        f"Instructor '{request.user.username}' attempted to reassign quiz '{quiz.title}' "
                        f"to unauthorized subject ID '{raw_subject}'."
                    ),
                )
                return render(
                    request,
                    'quiz/403.html',
                    {
                        'required_roles': ['Assigned Subject Instructor'],
                        'error_message': 'Access Denied: You are not authorized to assign quizzes to the selected subject.',
                    },
                    status=403,
                )

        form = QuizForm(request.POST, instance=quiz, instructor=request.user)
        questions_json = request.POST.get('questions_data')
        raw_questions = []
        if questions_json:
            try:
                raw_questions = json.loads(questions_json)
            except (json.JSONDecodeError, TypeError):
                messages.error(request, "Invalid questions format submitted.")
        else:
            raw_questions = _parse_indexed_questions(request.POST)

        validated_questions, question_errors = validate_questions_data(raw_questions)

        if form.is_valid() and not question_errors:
            try:
                with transaction.atomic():
                    quiz = form.save()
                    existing_questions_map = {q.id: q for q in quiz.questions.all()}
                    keep_ids = set()

                    for q_data in validated_questions:
                        qid = q_data.get('id')
                        try:
                            qid = int(qid) if qid is not None else None
                        except (ValueError, TypeError):
                            qid = None

                        if qid and qid in existing_questions_map:
                            q_obj = existing_questions_map[qid]
                            q_obj.question_text = q_data['question_text']
                            q_obj.question_type = q_data['question_type']
                            q_obj.option_a = q_data.get('option_a')
                            q_obj.option_b = q_data.get('option_b')
                            q_obj.option_c = q_data.get('option_c')
                            q_obj.option_d = q_data.get('option_d')
                            q_obj.correct_answer = q_data['correct_answer']
                            q_obj.save()
                            keep_ids.add(qid)
                        else:
                            new_q = Question.objects.create(
                                quiz=quiz,
                                question_text=q_data['question_text'],
                                question_type=q_data['question_type'],
                                option_a=q_data.get('option_a'),
                                option_b=q_data.get('option_b'),
                                option_c=q_data.get('option_c'),
                                option_d=q_data.get('option_d'),
                                correct_answer=q_data['correct_answer']
                            )
                            keep_ids.add(new_q.id)

                    for qid, q_obj in existing_questions_map.items():
                        if qid not in keep_ids:
                            q_obj.delete()

                    AuditLog.objects.create(
                        actor=request.user,
                        actor_username=request.user.username,
                        action='QUIZ_EDITED',
                        ip_address=get_client_ip(request),
                        quiz=quiz,
                        status='UPDATED',
                        details=f"Quiz '{quiz.title}' updated with {len(validated_questions)} question(s)."
                    )

                messages.success(
                    request,
                    f"Quiz '{quiz.title}' with {len(validated_questions)} question(s) was updated successfully!"
                )
                return redirect('instructor_dashboard')

            except Exception as e:
                messages.error(
                    request,
                    f"An error occurred while updating the quiz: {str(e)}. All changes have been rolled back."
                )
        else:
            for err in question_errors:
                messages.error(request, err)

    else:
        form = QuizForm(instance=quiz, instructor=request.user)

    existing_questions = [
        {
            'id': q.id,
            'question_text': q.question_text,
            'question_type': q.question_type,
            'option_a': q.option_a or '',
            'option_b': q.option_b or '',
            'option_c': q.option_c or '',
            'option_d': q.option_d or '',
            'correct_answer': q.correct_answer or ''
        }
        for q in quiz.questions.all().order_by('id')
    ]

    return render(request, 'quiz/edit_quiz.html', {
        'form': form,
        'quiz': quiz,
        'assigned_subjects': assigned_subjects,
        'existing_questions_json': json.dumps(existing_questions)
    })


# ==============================================================================
# JSON API Endpoints (C-PEITEL2B)
# ==============================================================================

def _authenticate_api_request(request):
    """
    Authenticates an API request using either:
    1. An active Django session (`request.user.is_authenticated`), or
    2. HTTP Basic Auth (`Authorization: Basic <base64(username:password)>`).
    Returns the authenticated active User instance, or None if unauthenticated.
    """
    if request.user and request.user.is_authenticated and request.user.is_active:
        return request.user

    auth_header = request.META.get('HTTP_AUTHORIZATION', '').strip()
    if not auth_header:
        return None

    parts = auth_header.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != 'basic':
        return None

    try:
        raw_credentials = base64.b64decode(parts[1].strip())
        try:
            decoded = raw_credentials.decode('utf-8')
        except UnicodeDecodeError:
            decoded = raw_credentials.decode('latin-1')
    except (binascii.Error, ValueError):
        return None

    if ':' not in decoded:
        return None

    username, password = decoded.split(':', 1)
    if not username or not password:
        return None

    user = authenticate(request, username=username, password=password)
    if user is not None and user.is_active:
        return user
    return None


def _is_api_quiz_manager(user):
    """
    Determines whether `user` is permitted to create quizzes via the JSON API.
    Returns (is_allowed: bool, is_admin: bool, denial_reason: str | None).
    """
    user_roles = set(user.groups.values_list('name', flat=True))
    if user.is_superuser or 'Administrator' in user_roles:
        return True, True, None

    if 'Instructor' in user_roles:
        profile = getattr(user, 'instructor_profile', None)
        if profile is not None and profile.is_authorized():
            return True, False, None
        return False, False, 'Your instructor account is not authorized to manage quizzes.'

    return False, False, 'Forbidden. Only authorized instructors or administrators can create quizzes.'


def _serialize_quiz_for_api(quiz, include_manager_fields=False):
    """
    Serializes a Quiz model instance into the JSON structure returned by /api/quizzes/.
    Sensitive instructor fields (such as access_pin) are strictly excluded for students.
    """
    question_count = getattr(quiz, 'question_count', None)
    if question_count is None:
        question_count = quiz.questions.count()

    subject_label = f"{quiz.subject.code} - {quiz.subject.name}" if quiz.subject else None
    deadline_local = timezone.localtime(quiz.deadline) if quiz.deadline else None

    payload = {
        'id': quiz.id,
        'title': quiz.title,
        'description': quiz.description,
        'subject': subject_label,
        'subject_id': quiz.subject_id,
        'time_limit': quiz.time_limit_minutes,
        'passing_percentage': quiz.passing_percentage,
        'is_active': quiz.is_active,
        'question_count': question_count,
        'deadline': quiz.deadline.isoformat() if quiz.deadline else None,
        'deadline_display': deadline_local.strftime('%b %d, %Y %I:%M %p') if deadline_local else '',
    }

    if include_manager_fields:
        payload.update({
            'access_pin': quiz.access_pin,
            'results_released': quiz.results_released,
            'sections': [sec.name for sec in quiz.sections.all()],
            'edit_url': reverse('edit_quiz', kwargs={'quiz_id': quiz.id}),
            'results_url': reverse('instructor_quiz_results', kwargs={'quiz_id': quiz.id}),
            'toggle_status_url': reverse('toggle_quiz_status', kwargs={'quiz_id': quiz.id}),
            'toggle_results_url': reverse('toggle_quiz_results', kwargs={'quiz_id': quiz.id}),
        })

    return payload


@csrf_exempt
def api_quizzes(request):
    """
    JSON API endpoint for listing/searching quizzes (GET) and creating quizzes (POST).
    Supports both Django session authentication and HTTP Basic Authentication.
    """
    user = _authenticate_api_request(request)
    if user is None:
        response = JsonResponse(
            {'error': 'Authentication credentials were not provided or are invalid.'},
            status=401,
        )
        response['WWW-Authenticate'] = 'Basic realm="securITquiz API"'
        return response

    if request.method == 'GET':
        user_roles = set(user.groups.values_list('name', flat=True))
        is_admin = user.is_superuser or 'Administrator' in user_roles
        is_instructor = 'Instructor' in user_roles
        is_student = 'Student' in user_roles

        if is_admin:
            qs = Quiz.objects.all()
            include_manager_fields = True
        elif is_instructor:
            profile = getattr(user, 'instructor_profile', None)
            if profile is None or not profile.is_authorized():
                return JsonResponse(
                    {'error': 'Forbidden. Your instructor account is not authorized.'},
                    status=403,
                )
            assigned_subjects = _get_instructor_assigned_subjects(user)
            qs = Quiz.objects.filter(created_by=user).filter(
                models.Q(subject__isnull=True) | models.Q(subject__in=assigned_subjects)
            )
            include_manager_fields = True
        elif is_student:
            qs = Quiz.objects.filter(is_active=True)
            include_manager_fields = False
        else:
            return JsonResponse(
                {'error': 'Forbidden. Account role is not permitted to access quizzes.'},
                status=403,
            )

        qs = (
            qs.select_related('subject')
            .prefetch_related('sections')
            .annotate(question_count=models.Count('questions', distinct=True))
            .order_by('-created_at')
        )

        q = request.GET.get('q', '').strip()
        if q:
            qs = qs.filter(
                models.Q(title__icontains=q)
                | models.Q(description__icontains=q)
                | models.Q(subject__code__icontains=q)
                | models.Q(subject__name__icontains=q)
            )

        if is_student and not is_admin and not is_instructor:
            quizzes = [quiz for quiz in qs if quiz.is_student_eligible(user)]
        else:
            quizzes = list(qs)

        serialized = [
            _serialize_quiz_for_api(quiz, include_manager_fields=include_manager_fields)
            for quiz in quizzes
        ]
        return JsonResponse(serialized, safe=False, status=200)

    if request.method == 'POST':
        is_allowed, is_admin, denial_reason = _is_api_quiz_manager(user)
        if not is_allowed:
            AuditLog.objects.create(
                actor=user,
                actor_username=user.username,
                action='UNAUTHORIZED_ACCESS_ATTEMPT',
                ip_address=get_client_ip(request),
                status='DENIED',
                details=f"User '{user.username}' attempted unauthorized POST to /api/quizzes/.",
            )
            return JsonResponse({'error': denial_reason}, status=403)

        try:
            raw_body = request.body.decode('utf-8') if request.body else ''
            data = json.loads(raw_body) if raw_body.strip() else None
        except (UnicodeDecodeError, json.JSONDecodeError):
            return JsonResponse({'error': 'Invalid JSON payload.'}, status=400)

        if not isinstance(data, dict):
            return JsonResponse({'error': 'Request body must be a JSON object.'}, status=400)

        errors = {}

        # Title (required)
        raw_title = data.get('title')
        if not isinstance(raw_title, str) or not raw_title.strip():
            errors['title'] = 'Title is required and must be a non-empty string.'
            title = ''
        else:
            title = raw_title.strip()
            if len(title) > 200:
                errors['title'] = 'Title cannot exceed 200 characters.'

        # Description (optional)
        raw_description = data.get('description', '')
        if raw_description is None:
            description = ''
        elif isinstance(raw_description, str):
            description = raw_description.strip()
        else:
            errors['description'] = 'Description must be a string.'
            description = ''

        # Time limit (optional, default 15)
        raw_time_limit = data.get('time_limit', data.get('time_limit_minutes', 15))
        if isinstance(raw_time_limit, bool):
            errors['time_limit'] = 'Time limit must be a positive integer.'
            time_limit_minutes = 15
        else:
            try:
                time_limit_minutes = int(raw_time_limit)
                if time_limit_minutes < 1:
                    errors['time_limit'] = 'Time limit must be at least 1 minute.'
            except (TypeError, ValueError):
                errors['time_limit'] = 'Time limit must be a positive integer.'
                time_limit_minutes = 15

        # Passing percentage (optional, default 50.0)
        raw_passing = data.get('passing_percentage', 50.0)
        if isinstance(raw_passing, bool):
            errors['passing_percentage'] = 'Passing percentage must be a number between 0 and 100.'
            passing_percentage = 50.0
        else:
            try:
                passing_percentage = float(raw_passing)
                if passing_percentage < 0.0 or passing_percentage > 100.0:
                    errors['passing_percentage'] = 'Passing percentage must be between 0 and 100.'
            except (TypeError, ValueError):
                errors['passing_percentage'] = 'Passing percentage must be a number between 0 and 100.'
                passing_percentage = 50.0

        # Active status (optional, default True)
        raw_is_active = data.get('is_active', True)
        if not isinstance(raw_is_active, bool):
            errors['is_active'] = 'is_active must be a boolean (true or false).'
            is_active = True
        else:
            is_active = raw_is_active

        # Access PIN (optional; auto-generated if omitted)
        raw_pin = data.get('access_pin')
        if raw_pin is None or (isinstance(raw_pin, str) and not raw_pin.strip()):
            access_pin = generate_secure_pin()
        elif isinstance(raw_pin, str):
            access_pin = raw_pin.strip().upper()
            if len(access_pin) != 6 or not access_pin.isalnum():
                errors['access_pin'] = 'Access PIN must be exactly 6 alphanumeric characters.'
            elif Quiz.objects.filter(access_pin=access_pin).exists():
                errors['access_pin'] = f"The access PIN '{access_pin}' is already in use by another quiz."
        else:
            errors['access_pin'] = 'Access PIN must be a 6-character alphanumeric string.'
            access_pin = ''

        # Deadline (optional; defaults to 7 days from now)
        raw_deadline = data.get('deadline')
        if raw_deadline is None or (isinstance(raw_deadline, str) and not raw_deadline.strip()):
            deadline = timezone.now() + datetime.timedelta(days=7)
        elif isinstance(raw_deadline, str):
            parsed_deadline = parse_datetime(raw_deadline.strip())
            if parsed_deadline is None:
                errors['deadline'] = 'Deadline must be a valid ISO-8601 datetime string (e.g. 2026-12-31T23:59:00Z).'
                deadline = None
            else:
                if timezone.is_naive(parsed_deadline):
                    parsed_deadline = timezone.make_aware(parsed_deadline, timezone.get_current_timezone())
                if parsed_deadline <= timezone.now():
                    errors['deadline'] = 'The deadline must be set to a future date and time.'
                deadline = parsed_deadline
        else:
            errors['deadline'] = 'Deadline must be an ISO-8601 datetime string.'
            deadline = None

        # Subject resolution and authorization
        subject_obj = None
        raw_subject = data.get('subject_id', data.get('subject'))
        if raw_subject is not None and raw_subject != '':
            if isinstance(raw_subject, bool):
                errors['subject'] = 'Invalid subject identifier.'
            elif isinstance(raw_subject, int) or (isinstance(raw_subject, str) and raw_subject.strip().isdigit()):
                subject_obj = Subject.objects.filter(pk=int(raw_subject), is_active=True).first()
                if subject_obj is None:
                    errors['subject'] = f"Active subject with ID '{raw_subject}' was not found."
            elif isinstance(raw_subject, str):
                subj_key = raw_subject.strip()
                subject_obj = (
                    Subject.objects.filter(code__iexact=subj_key, is_active=True).first()
                    or Subject.objects.filter(name__iexact=subj_key, is_active=True).first()
                )
                if subject_obj is None:
                    errors['subject'] = f"Active subject '{subj_key}' was not found."
            else:
                errors['subject'] = 'Subject must be a subject ID or subject code string.'

            if subject_obj is not None and not is_admin:
                assigned_subjects = _get_instructor_assigned_subjects(user)
                if not assigned_subjects.filter(pk=subject_obj.pk).exists():
                    AuditLog.objects.create(
                        actor=user,
                        actor_username=user.username,
                        action='UNAUTHORIZED_ACCESS_ATTEMPT',
                        ip_address=get_client_ip(request),
                        status='DENIED',
                        details=(
                            f"Instructor '{user.username}' attempted to create a quiz via API "
                            f"for unassigned subject '{subject_obj.code}'."
                        ),
                    )
                    return JsonResponse(
                        {'error': 'Forbidden. You are not authorized to create quizzes for the selected subject.'},
                        status=403,
                    )
        elif is_active and not is_admin and 'subject' not in errors:
            errors['subject'] = (
                "Published quizzes must be assigned to one of your active subjects "
                "(or set 'is_active': false to save as an inactive draft)."
            )

        # Optional sections list
        resolved_sections = []
        raw_sections = data.get('sections')
        if raw_sections is not None:
            if not isinstance(raw_sections, list):
                errors['sections'] = 'Sections must be a list of active section IDs or names.'
            else:
                for sec_val in raw_sections:
                    sec_obj = None
                    if isinstance(sec_val, int) and not isinstance(sec_val, bool):
                        sec_obj = Section.objects.filter(pk=sec_val, is_active=True).first()
                    elif isinstance(sec_val, str) and sec_val.strip():
                        sec_clean = sec_val.strip()
                        if sec_clean.isdigit():
                            sec_obj = Section.objects.filter(pk=int(sec_clean), is_active=True).first()
                        else:
                            sec_obj = Section.objects.filter(name__iexact=sec_clean, is_active=True).first()
                    if sec_obj is None:
                        errors['sections'] = f"Active section '{sec_val}' was not found."
                        break
                    resolved_sections.append(sec_obj)

        # Optional questions list
        validated_questions = []
        raw_questions = data.get('questions')
        if raw_questions is not None:
            if not isinstance(raw_questions, list):
                errors['questions'] = 'Questions must be a list of question objects.'
            else:
                validated_questions, q_errors = validate_questions_data(raw_questions)
                if q_errors:
                    errors['questions'] = q_errors

        if errors:
            return JsonResponse({'error': 'Validation failed.', 'details': errors}, status=400)

        with transaction.atomic():
            quiz = Quiz.objects.create(
                title=title,
                description=description,
                subject=subject_obj,
                time_limit_minutes=time_limit_minutes,
                deadline=deadline,
                access_pin=access_pin,
                passing_percentage=passing_percentage,
                is_active=is_active,
                created_by=user,
            )
            if resolved_sections:
                quiz.sections.set(resolved_sections)

            for q_data in validated_questions:
                Question.objects.create(
                    quiz=quiz,
                    question_text=q_data['question_text'],
                    question_type=q_data['question_type'],
                    option_a=q_data.get('option_a'),
                    option_b=q_data.get('option_b'),
                    option_c=q_data.get('option_c'),
                    option_d=q_data.get('option_d'),
                    correct_answer=q_data['correct_answer'],
                )

            AuditLog.objects.create(
                actor=user,
                actor_username=user.username,
                action='QUIZ_CREATED',
                ip_address=get_client_ip(request),
                quiz=quiz,
                status='CREATED',
                details=f"Quiz '{quiz.title}' created via JSON API with {len(validated_questions)} question(s).",
            )

        quiz.question_count = len(validated_questions)
        return JsonResponse(
            _serialize_quiz_for_api(quiz, include_manager_fields=True),
            status=201,
        )

    response = JsonResponse(
        {'error': f"Method '{request.method}' not allowed. Allowed methods: GET, POST."},
        status=405,
    )
    response['Allow'] = 'GET, POST'
    return response
