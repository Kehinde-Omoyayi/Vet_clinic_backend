from rest_framework.permissions import BasePermission


class CanViewAPIDocumentation(BasePermission):
    message = "You do not have permission to access the API documentation."

    def has_permission(self, request, view):
        user = request.user

        return bool(
            user
            and user.is_authenticated
            and user.is_active
            and user.is_staff
            and user.has_perm("base_auth.view_api_documentation")
        )