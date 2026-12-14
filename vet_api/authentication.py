from django.conf import settings
from rest_framework.authentication import CSRFCheck
from rest_framework.exceptions import PermissionDenied
from rest_framework_simplejwt.authentication import JWTAuthentication


class CookieJWTAuthentication(JWTAuthentication):

    def authenticate(self, request):
        header = self.get_header(request)

        if header is not None:
            raw_token = self.get_raw_token(header)
            if raw_token is None:
                return None
        else:
            cookie_name = getattr(settings, "JWT_AUTH_COOKIE", "access_token")
            cookie_token = request.COOKIES.get(cookie_name)

            if not cookie_token:
                return None

            raw_token = cookie_token.encode("utf-8")
            self.enforce_csrf(request)

        validated_token = self.get_validated_token(raw_token)
        user = self.get_user(validated_token)

        return user, validated_token

    def enforce_csrf(self, request):
        django_request = request._request
        check = CSRFCheck(lambda req: None)

        check.process_request(django_request)
        reason = check.process_view(django_request, None, (), {})

        if reason:
            raise PermissionDenied(f"CSRF verification failed: {reason}")