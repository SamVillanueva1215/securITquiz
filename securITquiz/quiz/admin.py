
from django import forms
from django.contrib import admin
from .models import (
    Section,
    Subject,
    StudentProfile,
    InstructorProfile,
    Quiz,
    Question,
    QuizSubmission,
    SecurityLog,
    AuditLog,
)


class SubjectAdminForm(forms.ModelForm):
    class Meta:
        model = Subject
        fields = '__all__'

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if 'instructors' in self.fields:
            self.fields['instructors'].queryset = (
                InstructorProfile.objects.filter(status__in=InstructorProfile.AUTHORIZED_STATUSES)
                .select_related('user')
                .order_by('full_name')
            )

    def clean_instructors(self):
        instructors = self.cleaned_data.get('instructors')
        if instructors is not None:
            unauthorized = [inst for inst in instructors if not inst.is_authorized()]
            if unauthorized:
                raise forms.ValidationError(
                    "Rejected or unauthorized instructors may not be assigned to teach a subject."
                )
        return instructors


@admin.register(Subject)
class SubjectAdmin(admin.ModelAdmin):
    form = SubjectAdminForm
    list_display = ('code', 'name', 'is_active', 'get_instructors', 'created_at')
    list_filter = ('is_active', 'created_at', 'instructors')
    search_fields = ('code', 'name', 'description', 'instructors__full_name', 'instructors__user__username')
    filter_horizontal = ('instructors',)

    @admin.display(description='Assigned Instructors')
    def get_instructors(self, obj):
        return ", ".join(inst.full_name for inst in obj.instructors.all()) or "—"

    def formfield_for_manytomany(self, db_field, request, **kwargs):
        if db_field.name == 'instructors':
            kwargs['queryset'] = (
                InstructorProfile.objects.filter(status__in=InstructorProfile.AUTHORIZED_STATUSES)
                .select_related('user')
                .order_by('full_name')
            )
        return super().formfield_for_manytomany(db_field, request, **kwargs)


@admin.register(Section)
class SectionAdmin(admin.ModelAdmin):
    list_display = ('name', 'academic_year', 'is_active', 'created_at')
    list_filter = ('is_active', 'academic_year', 'created_at')
    search_fields = ('name', 'academic_year')


@admin.register(StudentProfile)
class StudentProfileAdmin(admin.ModelAdmin):
    list_display = ('full_name', 'student_id', 'user', 'section')
    list_filter = ('section', 'enrolled_subjects')
    search_fields = ('full_name', 'student_id', 'user__username', 'section__name', 'enrolled_subjects__code')
    filter_horizontal = ('enrolled_subjects',)


@admin.register(InstructorProfile)
class InstructorProfileAdmin(admin.ModelAdmin):
    list_display = (
        'full_name',
        'user',
        'department',
        'status',
        'get_assigned_subjects',
        'requested_at',
        'reviewed_at',
        'reviewed_by',
    )
    list_filter = ('status', 'department', 'subjects', 'requested_at')
    search_fields = ('full_name', 'user__username', 'user__email', 'department', 'subjects__code', 'subjects__name')
    readonly_fields = ('requested_at', 'reviewed_at', 'reviewed_by')
    actions = ['approve_instructors', 'reject_instructors']

    @admin.display(description='Assigned Subjects')
    def get_assigned_subjects(self, obj):
        return ", ".join(subj.code for subj in obj.subjects.all()) or "—"

    @admin.action(description="Approve selected instructor applications")
    def approve_instructors(self, request, queryset):
        count = 0
        for profile in queryset:
            profile.approve(request.user)
            count += 1
        self.message_user(
            request,
            f"{count} instructor application(s) have been successfully approved."
        )

    @admin.action(description="Reject selected instructor applications")
    def reject_instructors(self, request, queryset):
        count = 0
        for profile in queryset:
            profile.reject(request.user, reason="Application rejected by administrator via Admin Console.")
            count += 1
        self.message_user(
            request,
            f"{count} instructor application(s) have been rejected."
        )


@admin.register(Quiz)
class QuizAdmin(admin.ModelAdmin):
    list_display = ('title', 'subject', 'created_by', 'is_active', 'deadline', 'created_at')
    list_filter = ('is_active', 'results_released', 'subject', 'sections', 'created_at')
    search_fields = ('title', 'created_by__username', 'subject__code', 'subject__name', 'sections__name')
    filter_horizontal = ('sections',)


@admin.register(Question)
class QuestionAdmin(admin.ModelAdmin):
    list_display = ('quiz', 'question_type', 'question_text')
    list_filter = ('question_type', 'quiz')


@admin.register(QuizSubmission)
class QuizSubmissionAdmin(admin.ModelAdmin):
    list_display = ('student', 'quiz', 'score', 'percentage', 'submitted_at')
    search_fields = ('student__username', 'quiz__title')


@admin.register(SecurityLog)
class SecurityLogAdmin(admin.ModelAdmin):
    list_display = ('username_attempted', 'ip_address', 'timestamp', 'is_success')
    list_filter = ('is_success',)
    search_fields = ('username_attempted', 'ip_address')


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = ('timestamp', 'actor_username', 'action', 'status', 'ip_address', 'device_id')
    list_filter = ('action', 'status', 'timestamp')
    search_fields = ('actor_username', 'details', 'ip_address', 'device_id')
    readonly_fields = [f.name for f in AuditLog._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
