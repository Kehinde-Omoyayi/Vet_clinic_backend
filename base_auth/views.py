
import hashlib
import hmac
import logging
import secrets

import requests
import cachecontrol

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import make_password
from django.contrib.auth.models import update_last_login
from django.core.cache import cache
from django.core.mail import send_mail
from django.db import IntegrityError, transaction
from django.utils import timezone

from google.auth.exceptions import GoogleAuthError
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token as google_id_token
from google.auth.transport.requests import Request as GoogleRequest

from rest_framework import serializers, status
from rest_framework.exceptions import APIException
from rest_framework.parsers import JSONParser
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from rest_framework_simplejwt.exceptions import InvalidToken, TokenError
from rest_framework_simplejwt.serializers import TokenRefreshSerializer
from rest_framework_simplejwt.settings import api_settings
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.token_blacklist.models import BlacklistedToken, OutstandingToken

from drf_spectacular.utils import extend_schema, OpenApiExample, OpenApiResponse

from .serializers import (
    RegisterSerializer,
    VerifyRegistrationOTPSerializer,
    ResendRegistrationOTPSerializer,
    LoginSerializer,
    GoogleOAuthSerializer,
    ForgotPasswordSerializer,
    VerifyPasswordResetOTPSerializer,
    ResetPasswordSerializer,
    LogoutSerializer,
    MobileRefreshSerializer,
)

#from .tasks import send_email_task


User = get_user_model()

logger = logging.getLogger(__name__)


# ==========================================================
# AUTHENTICATION CONFIGURATION
# ==========================================================

AUTH_OTP_TTL_SECONDS = getattr(settings, "AUTH_OTP_TTL_SECONDS", 300)
AUTH_OTP_MAX_ATTEMPTS = getattr(settings, "AUTH_OTP_MAX_ATTEMPTS", 5)
AUTH_OTP_RESEND_SECONDS = getattr(settings, "AUTH_OTP_RESEND_SECONDS", 300)

AUTH_RESET_TOKEN_TTL_SECONDS = getattr(settings, "AUTH_RESET_TOKEN_TTL_SECONDS", 600)

AUTH_LOGIN_MAX_FAILURES = getattr(settings, "AUTH_LOGIN_MAX_FAILURES", 10)
AUTH_LOGIN_IP_MAX_FAILURES = getattr(settings, "AUTH_LOGIN_IP_MAX_FAILURES", 30)
AUTH_LOGIN_FAILURE_WINDOW = getattr(settings, "AUTH_LOGIN_FAILURE_WINDOW_SECONDS", 900)

AUTH_REGISTER_IP_MAX = getattr(settings, "AUTH_REGISTER_IP_MAX", 15)
AUTH_REGISTER_WINDOW = getattr(settings, "AUTH_REGISTER_WINDOW_SECONDS", 3600)

AUTH_RECOVERY_IP_MAX = 20
AUTH_RECOVERY_WINDOW = 3600

GENERIC_OTP_ERROR = "Invalid or expired OTP. Please request a new code."


# ==========================================================
# CACHE FAILURE HANDLING
# ==========================================================

class AuthenticationServiceUnavailable(APIException):
    status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    default_detail = "Authentication services are temporarily unavailable. Please try again."
    default_code = "authentication_service_unavailable"


def _cache_get(key, default=None):
    try:
        return cache.get(key, default)
    except Exception as exc:
        logger.exception("Authentication cache read failed.")
        raise AuthenticationServiceUnavailable() from exc


def _cache_set(key, value, timeout):
    try:
        return cache.set(key, value, timeout=timeout)
    except Exception as exc:
        logger.exception("Authentication cache write failed.")
        raise AuthenticationServiceUnavailable() from exc


def _cache_add(key, value, timeout):
    try:
        return cache.add(key, value, timeout=timeout)
    except Exception as exc:
        logger.exception("Authentication cache add failed.")
        raise AuthenticationServiceUnavailable() from exc


def _cache_delete(key):
    try:
        return cache.delete(key)
    except Exception as exc:
        logger.exception("Authentication cache deletion failed.")
        raise AuthenticationServiceUnavailable() from exc


def _cache_increment(key, timeout):
    try:
        if cache.add(key, 1, timeout=timeout):
            return 1

        try:
            return int(cache.incr(key))

        except ValueError:
            if cache.add(key, 1, timeout=timeout):
                return 1

            return int(cache.get(key, 1) or 1)

    except AuthenticationServiceUnavailable:
        raise

    except Exception as exc:
        logger.exception("Authentication counter update failed.")
        raise AuthenticationServiceUnavailable() from exc


# ==========================================================
# EMAIL AND SECURITY HELPERS
# ==========================================================

def _normalize_email(email):
    return str(email or "").strip().casefold()


def _keyed_digest(label, value):
    secret = settings.SECRET_KEY.encode("utf-8")
    message = f"{label}\0{value}".encode("utf-8")

    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def _otp_cache_key(purpose, email):
    digest = _keyed_digest("email", _normalize_email(email))
    return f"auth:otp:{purpose}:{digest}"


def _otp_attempts_key(purpose, email):
    digest = _keyed_digest("email", _normalize_email(email))
    return f"auth:otp-attempts:{purpose}:{digest}"


def _otp_cooldown_key(purpose, email):
    digest = _keyed_digest("email", _normalize_email(email))
    return f"auth:otp-cooldown:{purpose}:{digest}"


def _otp_lock_key(purpose, email):
    digest = _keyed_digest("email", _normalize_email(email))
    return f"auth:otp-lock:{purpose}:{digest}"


def _reset_token_cache_key(token):
    digest = _keyed_digest("reset-token", str(token))
    return f"auth:reset-token:{digest}"


def _reset_token_lock_key(token):
    digest = _keyed_digest("reset-token", str(token))
    return f"auth:reset-lock:{digest}"


def _hash_otp(purpose, email, code):
    email = _normalize_email(email)
    return _keyed_digest(f"otp:{purpose}:{email}", str(code))


def _verify_otp(purpose, email, code, stored_digest):
    if not isinstance(stored_digest, str) or not stored_digest:
        return False

    candidate = _hash_otp(purpose, email, code)

    return hmac.compare_digest(candidate, stored_digest)


def _generate_otp():
    return f"{secrets.randbelow(900000) + 100000:06d}"


def _store_otp(purpose, email, code):
    return _cache_set(
        _otp_cache_key(purpose, email),
        _hash_otp(purpose, email, code),
        AUTH_OTP_TTL_SECONDS,
    )


def _otp_attempts_exhausted(purpose, email):
    attempts = int(
        _cache_get(_otp_attempts_key(purpose, email), 0) or 0
    )

    return attempts >= AUTH_OTP_MAX_ATTEMPTS


def _record_otp_failure(purpose, email):
    return _cache_increment(
        _otp_attempts_key(purpose, email),
        AUTH_OTP_TTL_SECONDS,
    )


def _claim_otp_cooldown(purpose, email):
    return _cache_add(
        _otp_cooldown_key(purpose, email),
        "1",
        AUTH_OTP_RESEND_SECONDS,
    )


def _verify_and_consume_otp(purpose, email, code):
    lock_key = _otp_lock_key(purpose, email)

    if not _cache_add(lock_key, secrets.token_urlsafe(12), timeout=30):
        return "busy"

    try:
        stored_digest = _cache_get(_otp_cache_key(purpose, email))

        if not _verify_otp(purpose, email, code, stored_digest):
            return "invalid"

        _cache_delete(_otp_cache_key(purpose, email))

        return "valid"

    finally:
        _cache_delete(lock_key)


# ==========================================================
# EMAIL DELIVERY
# ==========================================================

"""
#no money for celery yet
def _send_otp_email(user, code, purpose):
    if purpose == "registration":
        subject = "Verify your Veterinary API account"

        message = (
            f"Hello {user.full_name},\n\n"
            f"Your email verification code is {code}.\n\n"
            "This code expires in 5 minutes.\n"
            "If you did not initiate this request, please ignore this email."
        )

    elif purpose == "password_reset":
        subject = "Veterinary API password reset"

        message = (
            f"Hello {user.full_name},\n\n"
            f"Your password reset code is {code}.\n\n"
            "This code expires in 5 minutes.\n"
            "If you did not request this reset, please ignore this email."
        )

    else:
        raise ValueError("Unsupported OTP purpose.")

    task = send_email_task.delay(
        subject=subject,
        message=message,
        recipient_list=[user.email],
        from_email=settings.DEFAULT_FROM_EMAIL,
    )

    return task.id
"""

def _send_otp_email(user, code, purpose):
    if purpose == "registration":
        subject = "Verify your Veterinary API account"
        message = (
            f"Hello {user.full_name},\n\n"
            f"Your email verification code is {code}.\n\n"
            "This code expires in 5 minutes.\n"
            "If you did not initiate this request, please ignore this email."
        )

    elif purpose == "password_reset":
        subject = "Veterinary API password reset"
        message = (
            f"Hello {user.full_name},\n\n"
            f"Your password reset code is {code}.\n\n"
            "This code expires in 5 minutes.\n"
            "If you did not request this reset, please ignore this email."
        )

    else:
        raise ValueError("Unsupported OTP purpose.")

    sent = send_mail(
        subject=subject,
        message=message,
        from_email=settings.DEFAULT_FROM_EMAIL,
        recipient_list=[user.email],
        fail_silently=False,
    )

    if sent != 1:
        raise RuntimeError("OTP email was not accepted by the email backend.")

    return sent



def _issue_and_send_otp(user, purpose):
    email = _normalize_email(user.email)

    if not _claim_otp_cooldown(purpose, email):
        return False

    code = _generate_otp()

    try:
        _store_otp(purpose, email, code)
        _send_otp_email(user, code, purpose)

        _cache_delete(_otp_attempts_key(purpose, email))

        return True

    except Exception:
        _cache_delete(_otp_cache_key(purpose, email))
        _cache_delete(_otp_cooldown_key(purpose, email))
        raise


# ==========================================================
# REQUEST ABUSE PROTECTION
# ==========================================================

def _client_ip(request):
    return request.META.get("REMOTE_ADDR") or "unknown"


def _counter_key(scope, identity):
    digest = _keyed_digest(scope, str(identity))
    return f"auth:counter:{scope}:{digest}"


def _is_counter_exhausted(scope, identity, maximum):
    key = _counter_key(scope, identity)
    count = int(_cache_get(key, 0) or 0)

    return count >= maximum


def _record_counter(scope, identity, window):
    return _cache_increment(_counter_key(scope, identity), window)


def _login_is_blocked(request, email):
    return (
        _is_counter_exhausted(
            "login-email", email, AUTH_LOGIN_MAX_FAILURES
        )
        or
        _is_counter_exhausted(
            "login-ip", _client_ip(request), AUTH_LOGIN_IP_MAX_FAILURES
        )
    )


def _record_login_failure(request, email):
    _record_counter("login-email", email, AUTH_LOGIN_FAILURE_WINDOW)
    _record_counter("login-ip", _client_ip(request), AUTH_LOGIN_FAILURE_WINDOW)


def _registration_ip_blocked(request):
    return _is_counter_exhausted(
        "register-ip", _client_ip(request), AUTH_REGISTER_IP_MAX
    )


def _record_registration_attempt(request):
    return _record_counter(
        "register-ip", _client_ip(request), AUTH_REGISTER_WINDOW
    )


def _recovery_ip_blocked(request):
    return _is_counter_exhausted(
        "recovery-ip", _client_ip(request), AUTH_RECOVERY_IP_MAX
    )


def _record_recovery_attempt(request):
    return _record_counter(
        "recovery-ip", _client_ip(request), AUTH_RECOVERY_WINDOW
    )


# ==========================================================
# JWT TOKEN HELPERS
# ==========================================================

def _issue_mobile_tokens(user):
    refresh = RefreshToken.for_user(user)
    access = refresh.access_token

    update_last_login(None, user)

    return {
        "token_type": "Bearer",
        "access": str(access),
        "refresh": str(refresh),
        "access_expires_in": int(api_settings.ACCESS_TOKEN_LIFETIME.total_seconds()),
        "refresh_expires_in": int(api_settings.REFRESH_TOKEN_LIFETIME.total_seconds()),
    }


def _mobile_login_response(user):
    tokens = _issue_mobile_tokens(user)

    return Response(
        {
            "message": "Login successful.",
            "action": "OPEN_DASHBOARD",
            **tokens,
            "user": {
                "id": str(user.pk),
                "full_name": user.full_name,
                "email": user.email,
                "phone_number": user.phone_number,
            },
        },
        status=status.HTTP_200_OK,
    )


def _blacklist_user_refresh_tokens(user):
    outstanding_tokens = OutstandingToken.objects.filter(
        user=user,
        expires_at__gt=timezone.now(),
    )

    for outstanding_token in outstanding_tokens.iterator():
        BlacklistedToken.objects.get_or_create(token=outstanding_token)


def _generic_password_reset_response(email):
    return Response(
        {
            "message": "If an eligible account exists, a password reset code will be sent.",
            "action": "VERIFY_PASSWORD_RESET_OTP",
            "email": email,
            "retry_after": AUTH_OTP_RESEND_SECONDS,
        },
        status=status.HTTP_200_OK,
    )


# ==========================================================
# MOBILE API BASE
# ==========================================================

class NoStoreAPIView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]
    parser_classes = [JSONParser]

    def finalize_response(self, request, response, *args, **kwargs):
        response = super().finalize_response(
            request, response, *args, **kwargs
        )

        response["Cache-Control"] = "no-store, private"
        response["Pragma"] = "no-cache"

        return response


# ==========================================================
# USER REGISTRATION
# ==========================================================

class RegisterView(NoStoreAPIView):

    @extend_schema(
        tags=["Authentication"],
        summary="Register a new account",
        description=(
            "Creates an inactive user account and sends a registration "
            "OTP to the supplied email address. The account becomes "
            "active after successful OTP verification."
        ),
        request=RegisterSerializer,
        responses={
            201: OpenApiResponse(description="Account created. OTP verification required."),
            400: OpenApiResponse(description="Invalid registration information."),
            429: OpenApiResponse(description="Registration limit reached."),
            503: OpenApiResponse(description="Email or authentication service unavailable."),
        },
        examples=[
            OpenApiExample(
                "Registration request",
                request_only=True,
                value={
                    "full_name": "Amina Bello",
                    "email": "amina@example.com",
                    "phone_number": "+2348012345678",
                    "password": "Example-Password-123!",
                },
            ),
            OpenApiExample(
                "Registration response",
                response_only=True,
                value={
                    "message": "Account created successfully. Please verify your email.",
                    "action": "VERIFY_REGISTRATION_OTP",
                    "email": "amina@example.com",
                    "expires_in": 300,
                },
            ),
        ],
    )
    def post(self, request, *args, **kwargs):
        if _registration_ip_blocked(request):
            return Response(
                {"error": "Too many registration attempts. Please try again later."},
                status=status.HTTP_429_TOO_MANY_REQUESTS,
            )

        _record_registration_attempt(request)

        serializer = RegisterSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        try:
            with transaction.atomic():
                user = serializer.save()

        except IntegrityError:
            return Response(
                {"error": "An account with these details already exists."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            sent = _issue_and_send_otp(user, "registration")

        except Exception:
            logger.exception("Registration OTP delivery failed.")

            return Response(
                {
                    "message": "Your account was created, but the verification email could not be delivered.",
                    "action": "RESEND_REGISTRATION_OTP",
                    "email": user.email,
                },
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )

        if not sent:
            return Response(
                {
                    "error": "A verification code was recently requested. Please wait before trying again."
                },
                status=status.HTTP_429_TOO_MANY_REQUESTS,
            )

        return Response(
            {
                "message": "Account created successfully. Please verify your email.",
                "action": "VERIFY_REGISTRATION_OTP",
                "email": user.email,
                "expires_in": AUTH_OTP_TTL_SECONDS,
            },
            status=status.HTTP_201_CREATED,
        )


# ==========================================================
# RESEND REGISTRATION OTP
# ==========================================================

class ResendRegistrationOTPView(NoStoreAPIView):

    @extend_schema(
        tags=["Authentication"],
        summary="Resend registration OTP",
        description="Requests a new email verification code for an eligible unverified account.",
        request=ResendRegistrationOTPSerializer,
        responses={
            200: OpenApiResponse(description="Generic OTP resend response."),
            400: OpenApiResponse(description="Invalid request."),
            503: OpenApiResponse(description="Authentication service unavailable."),
        },
    )
    def post(self, request, *args, **kwargs):
        serializer = ResendRegistrationOTPSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        email = serializer.validated_data["email"]
        user = User.objects.filter(email__iexact=email).first()

        if user and not user.email_verified and not user.is_active:
            try:
                _issue_and_send_otp(user, "registration")

            except AuthenticationServiceUnavailable:
                raise

            except Exception:
                logger.exception("Registration OTP resend failed.")

        return Response(
            {
                "message": "If an unverified account exists, a verification code has been sent.",
                "action": "ENTER_REGISTRATION_OTP",
                "email": email,
                "retry_after": AUTH_OTP_RESEND_SECONDS,
            },
            status=status.HTTP_200_OK,
        )


# ==========================================================
# REGISTRATION OTP VERIFICATION
# ==========================================================

class VerifyRegistrationOTPView(NoStoreAPIView):

    @extend_schema(
        tags=["Authentication"],
        summary="Verify registration OTP",
        description="Verifies the registration OTP and activates the account.",
        request=VerifyRegistrationOTPSerializer,
        responses={
            200: OpenApiResponse(description="Email verification successful."),
            400: OpenApiResponse(description="Invalid or expired OTP."),
            409: OpenApiResponse(description="Verification already in progress."),
            429: OpenApiResponse(description="OTP attempt limit reached."),
        },
        examples=[
            OpenApiExample(
                "OTP verification request",
                request_only=True,
                value={"email": "amina@example.com", "otp": "123456"},
            ),
            OpenApiExample(
                "OTP verification response",
                response_only=True,
                value={
                    "message": "Email verification successful. Your account is now active.",
                    "action": "PROCEED_TO_LOGIN",
                    "email": "amina@example.com",
                },
            ),
        ],
    )
    def post(self, request, *args, **kwargs):
        serializer = VerifyRegistrationOTPSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        email = serializer.validated_data["email"]
        code = serializer.validated_data["otp"]

        if _otp_attempts_exhausted("registration", email):
            _cache_delete(_otp_cache_key("registration", email))

            return Response(
                {"error": "Too many invalid OTP attempts. Please request a new code."},
                status=status.HTTP_429_TOO_MANY_REQUESTS,
            )

        user = User.objects.filter(email__iexact=email).first()

        if user is None or user.email_verified or user.is_active:
            _record_otp_failure("registration", email)

            return Response(
                {"error": GENERIC_OTP_ERROR},
                status=status.HTTP_400_BAD_REQUEST,
            )

        result = _verify_and_consume_otp("registration", email, code)

        if result == "busy":
            return Response(
                {"error": "Verification is already being processed. Please retry."},
                status=status.HTTP_409_CONFLICT,
            )

        if result != "valid":
            attempts = _record_otp_failure("registration", email)

            if attempts >= AUTH_OTP_MAX_ATTEMPTS:
                _cache_delete(_otp_cache_key("registration", email))

                return Response(
                    {"error": "Too many invalid OTP attempts. Please request a new code."},
                    status=status.HTTP_429_TOO_MANY_REQUESTS,
                )

            return Response(
                {"error": GENERIC_OTP_ERROR},
                status=status.HTTP_400_BAD_REQUEST,
            )

        with transaction.atomic():
            user = User.objects.select_for_update().get(pk=user.pk)

            if user.email_verified or user.is_active:
                return Response(
                    {"error": GENERIC_OTP_ERROR},
                    status=status.HTTP_400_BAD_REQUEST,
                )

            user.email_verified = True
            user.is_active = True
            user.save(update_fields=["email_verified", "is_active"])

        _cache_delete(_otp_attempts_key("registration", email))
        _cache_delete(_otp_cooldown_key("registration", email))

        return Response(
            {
                "message": "Email verification successful. Your account is now active.",
                "action": "PROCEED_TO_LOGIN",
                "email": user.email,
            },
            status=status.HTTP_200_OK,
        )


# ==========================================================
# MOBILE LOGIN
# ==========================================================

class LoginView(NoStoreAPIView):

    @extend_schema(
        tags=["Authentication"],
        summary="Mobile login using email and password",
        description=(
            "Authenticates an existing active and email-verified account. "
            "Returns access and refresh JWTs in JSON for native mobile storage."
        ),
        request=LoginSerializer,
        responses={
            200: OpenApiResponse(description="Login successful with JWT credentials."),
            400: OpenApiResponse(description="Invalid request fields."),
            401: OpenApiResponse(description="Invalid credentials."),
            403: OpenApiResponse(description="Email verification or account status requirement."),
            429: OpenApiResponse(description="Login failure limit reached."),
        },
        examples=[
            OpenApiExample(
                "Login request",
                request_only=True,
                value={
                    "email": "amina@example.com",
                    "password": "Example-Password-123!",
                },
            ),
            OpenApiExample(
                "Successful login",
                response_only=True,
                value={
                    "message": "Login successful.",
                    "action": "OPEN_DASHBOARD",
                    "token_type": "Bearer",
                    "access": "ACCESS_TOKEN",
                    "refresh": "REFRESH_TOKEN",
                    "access_expires_in": 180,
                    "refresh_expires_in": 604800,
                    "user": {
                        "id": "1",
                        "full_name": "Amina Bello",
                        "email": "amina@example.com",
                        "phone_number": "+2348012345678",
                    },
                },
            ),
            OpenApiExample(
                "Email not verified",
                response_only=True,
                value={
                    "error": "Please verify your email before logging in.",
                    "action": "VERIFY_REGISTRATION_OTP",
                    "email": "amina@example.com",
                },
            ),
        ],
    )
    def post(self, request, *args, **kwargs):
        email = _normalize_email(request.data.get("email", ""))

        if _login_is_blocked(request, email):
            return Response(
                {"error": "Too many failed login attempts. Please try again later."},
                status=status.HTTP_429_TOO_MANY_REQUESTS,
            )

        serializer = LoginSerializer(data=request.data)
        serializer.is_valid(raise_exception=False)

        if not serializer.is_valid():
            if "non_field_errors" in serializer.errors:
                _record_login_failure(request, email)

                return Response(
                    {"error": "Invalid email or password."},
                    status=status.HTTP_401_UNAUTHORIZED,
                )

            return Response(
                serializer.errors,
                status=status.HTTP_400_BAD_REQUEST,
            )

        user = serializer.validated_data["user"]

        if not user.email_verified:
            return Response(
                {
                    "error": "Please verify your email before logging in.",
                    "action": "VERIFY_REGISTRATION_OTP",
                    "email": user.email,
                },
                status=status.HTTP_403_FORBIDDEN,
            )

        if not user.is_active:
            return Response(
                {
                    "error": "This account is currently unavailable.",
                    "action": "CONTACT_SUPPORT",
                },
                status=status.HTTP_403_FORBIDDEN,
            )

        _cache_delete(_counter_key("login-email", email))

        return _mobile_login_response(user)


# ==========================================================
# GOOGLE MOBILE LOGIN
# ==========================================================

_google_session = cachecontrol.CacheControl(requests.Session())
_google_request = GoogleRequest(session=_google_session)
class GoogleLoginView(NoStoreAPIView):

    @extend_schema(
        tags=["Authentication"],
        summary="Google mobile authentication and registration",
        description=(
            "Verifies a Google ID token. Automatically creates an account "
            "for a first-time eligible Google user or authenticates an "
            "existing account linked to the same Google identity. "
            "New accounts with non-authoritative email domains require "
            "additional email OTP verification."
        ),
        request=GoogleOAuthSerializer,
        responses={
            200: OpenApiResponse(description="Google login successful."),
            202: OpenApiResponse(description="Account created; email OTP verification required."),
            400: OpenApiResponse(description="Invalid Google credential."),
            403: OpenApiResponse(description="Existing account requires verification or is unavailable."),
            409: OpenApiResponse(description="Google account must be linked to an existing account."),
            503: OpenApiResponse(description="Google or email verification service unavailable."),
        },
        examples=[
            OpenApiExample(
                "Google login request",
                request_only=True,
                value={"credential": "GOOGLE_ID_TOKEN_FROM_MOBILE_APP"},
            ),
            OpenApiExample(
                "New Google account",
                response_only=True,
                value={
                    "message": "Your account has been created successfully.",
                    "action": "OPEN_DASHBOARD",
                    "token_type": "Bearer",
                    "access": "ACCESS_TOKEN",
                    "refresh": "REFRESH_TOKEN",
                    "user": {
                        "id": "1",
                        "full_name": "Amina Bello",
                        "email": "amina@example.com",
                    },
                },
            ),
            OpenApiExample(
                "Additional email verification required",
                response_only=True,
                value={
                    "message": "Your account has been created. Please verify your email.",
                    "action": "VERIFY_REGISTRATION_OTP",
                    "email": "amina@example.com",
                    "expires_in": 300,
                },
            ),
        ],
    )
    def post(self, request, *args, **kwargs):
        serializer = GoogleOAuthSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        client_id = getattr(settings, "GOOGLE_OAUTH_CLIENT_ID", "")

        if not client_id:
            logger.error("Google OAuth client ID is not configured.")

            return Response(
                {"error": "Google authentication is currently unavailable."},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )

        # --------------------------------------------------
        # VERIFY GOOGLE ID TOKEN
        # --------------------------------------------------

        try:
            google_data = google_id_token.verify_oauth2_token(
                serializer.validated_data["credential"],
                _google_request,
                client_id,
            )

        except ValueError:
            logger.warning("Invalid Google ID token received.")

            return Response(
                {"error": "Invalid or expired Google credential."},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        except GoogleAuthError:
            logger.exception("Google identity verification failed.")

            return Response(
                {"error": "Google authentication is temporarily unavailable."},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )

        # --------------------------------------------------
        # VALIDATE GOOGLE IDENTITY CLAIMS
        # --------------------------------------------------

        issuer = google_data.get("iss")
        audience = google_data.get("aud")

        if issuer not in (
            "accounts.google.com",
            "https://accounts.google.com",
        ):
            return Response(
                {"error": "Invalid Google identity issuer."},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        if audience != client_id:
            return Response(
                {"error": "Google credential was issued for another application."},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        google_sub = str(google_data.get("sub") or "").strip()
        email = _normalize_email(google_data.get("email"))

        email_verified = (
            google_data.get("email_verified") is True
            or str(google_data.get("email_verified")).lower() == "true"
        )

        if not google_sub or not email or not email_verified:
            return Response(
                {"error": "Google did not provide a verified user identity."},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        # --------------------------------------------------
        # LOOK UP EXISTING GOOGLE IDENTITY
        # --------------------------------------------------

        user = User.objects.filter(google_sub=google_sub).first()

        if user is not None:

            if not user.email_verified:
                return Response(
                    {
                        "message": "Complete your email verification before continuing.",
                        "action": "VERIFY_REGISTRATION_OTP",
                        "email": user.email,
                    },
                    status=status.HTTP_403_FORBIDDEN,
                )

            if not user.is_active:
                return Response(
                    {"error": "This account is currently unavailable."},
                    status=status.HTTP_403_FORBIDDEN,
                )

            return _mobile_login_response(user)

        # --------------------------------------------------
        # CHECK FOR AN EXISTING PASSWORD ACCOUNT
        # --------------------------------------------------

        existing_user = User.objects.filter(email__iexact=email).first()

        if existing_user is not None:
            return Response(
                {
                    "error": "An account with this email already exists. Sign in using your existing method before linking Google.",
                    "action": "LINK_GOOGLE_AFTER_AUTHENTICATION",
                },
                status=status.HTTP_409_CONFLICT,
            )

        # --------------------------------------------------
        # DETERMINE GOOGLE EMAIL AUTHORITY
        # --------------------------------------------------

        email_domain = email.rsplit("@", 1)[-1]

        hosted_domain = str(
            google_data.get("hd") or ""
        ).strip().casefold()

        is_gmail = email_domain in {
            "gmail.com",
            "googlemail.com",
        }

        is_verified_workspace = (
            bool(hosted_domain)
            and hosted_domain == email_domain
        )

        google_email_is_authoritative = (
            email_verified
            and (is_gmail or is_verified_workspace)
        )

        # --------------------------------------------------
        # PREPARE NEW USER DETAILS
        # --------------------------------------------------

        full_name = " ".join(
            str(google_data.get("name") or "").split()
        )

        if not full_name:
            full_name = email.split("@", 1)[0].replace(".", " ").title()

        full_name = full_name[:40].strip()

        if len(full_name) < 2:
            full_name = "Google User"

        # Gmail and verified Google Workspace accounts can
        # be activated immediately.
        #
        # Other email domains require our own email OTP.

        account_verified = google_email_is_authoritative

        # --------------------------------------------------
        # CREATE GOOGLE ACCOUNT
        # --------------------------------------------------

        try:
            with transaction.atomic():
                user = User.objects.create_user(
                    email=email,
                    full_name=full_name,
                    password=None,
                    google_sub=google_sub,
                    is_active=account_verified,
                    email_verified=account_verified,
                )

        except IntegrityError:
            # Another request may have registered the same identity.
            # Never bypass uniqueness constraints or silently link
            # a different account.

            user = User.objects.filter(
                google_sub=google_sub
            ).first()

            if user is not None:
                if user.is_active and user.email_verified:
                    return _mobile_login_response(user)

            existing_user = User.objects.filter(
                email__iexact=email
            ).first()

            if existing_user is not None:
                return Response(
                    {
                        "error": "An account with this email already exists. Authenticate using your existing account.",
                        "action": "LINK_GOOGLE_AFTER_AUTHENTICATION",
                    },
                    status=status.HTTP_409_CONFLICT,
                )

            logger.exception("Google account creation conflict.")

            return Response(
                {"error": "Account creation could not be completed. Please try again."},
                status=status.HTTP_409_CONFLICT,
            )

        # --------------------------------------------------
        # NON-AUTHORITATIVE EMAIL VERIFICATION
        # --------------------------------------------------

        if not account_verified:

            try:
                sent = _issue_and_send_otp(
                    user,
                    "registration",
                )

            except AuthenticationServiceUnavailable:
                raise

            except Exception:
                logger.exception(
                    "Google account created but verification email failed."
                )

                return Response(
                    {
                        "message": "Your account was created, but email verification could not be delivered.",
                        "action": "RESEND_REGISTRATION_OTP",
                        "email": user.email,
                    },
                    status=status.HTTP_503_SERVICE_UNAVAILABLE,
                )

            if not sent:
                return Response(
                    {
                        "message": "Your account was created. Request a verification code before continuing.",
                        "action": "RESEND_REGISTRATION_OTP",
                        "email": user.email,
                    },
                    status=status.HTTP_202_ACCEPTED,
                )

            return Response(
                {
                    "message": "Your account was created successfully. Please verify your email.",
                    "action": "VERIFY_REGISTRATION_OTP",
                    "email": user.email,
                    "expires_in": AUTH_OTP_TTL_SECONDS,
                },
                status=status.HTTP_202_ACCEPTED,
            )

        # --------------------------------------------------
        # NEW VERIFIED GOOGLE USER
        # --------------------------------------------------

        return _mobile_login_response(user)


# ==========================================================
# FORGOT PASSWORD
# ==========================================================

class ForgotPasswordView(NoStoreAPIView):

    @extend_schema(
        tags=["Authentication"],
        summary="Request password reset OTP",
        description=(
            "Sends a password-reset OTP to an eligible account. "
            "The response does not reveal whether the submitted email exists."
        ),
        request=ForgotPasswordSerializer,
        responses={
            200: OpenApiResponse(description="Generic password recovery response."),
            400: OpenApiResponse(description="Invalid email address."),
            429: OpenApiResponse(description="Password recovery request limit reached."),
        },
        examples=[
            OpenApiExample(
                "Forgot password request",
                request_only=True,
                value={"email": "amina@example.com"},
            ),
            OpenApiExample(
                "Forgot password response",
                response_only=True,
                value={
                    "message": "If an eligible account exists, a password reset code will be sent.",
                    "action": "VERIFY_PASSWORD_RESET_OTP",
                    "email": "amina@example.com",
                    "retry_after": 300,
                },
            ),
        ],
    )
    def post(self, request, *args, **kwargs):
        if _recovery_ip_blocked(request):
            return Response(
                {"error": "Too many recovery requests. Please try again later."},
                status=status.HTTP_429_TOO_MANY_REQUESTS,
            )

        _record_recovery_attempt(request)

        serializer = ForgotPasswordSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        email = serializer.validated_data["email"]

        user = User.objects.filter(email__iexact=email).first()

        if user and user.is_active and user.email_verified:
            try:
                _issue_and_send_otp(user, "password_reset")

            except AuthenticationServiceUnavailable:
                raise

            except Exception:
                logger.exception("Password reset OTP delivery failed.")

        return _generic_password_reset_response(email)


# ==========================================================
# PASSWORD RESET OTP VERIFICATION
# ==========================================================

class VerifyPasswordResetOTPView(NoStoreAPIView):

    @extend_schema(
        tags=["Authentication"],
        summary="Verify password reset OTP",
        description=(
            "Verifies the password-reset OTP and issues a short-lived, "
            "single-use reset token for the mobile application."
        ),
        request=VerifyPasswordResetOTPSerializer,
        responses={
            200: OpenApiResponse(description="OTP verified and reset token issued."),
            400: OpenApiResponse(description="Invalid or expired OTP."),
            409: OpenApiResponse(description="Verification already in progress."),
            429: OpenApiResponse(description="OTP attempt limit reached."),
        },
        examples=[
            OpenApiExample(
                "Reset OTP request",
                request_only=True,
                value={"email": "amina@example.com", "otp": "123456"},
            ),
            OpenApiExample(
                "Reset OTP successful",
                response_only=True,
                value={
                    "message": "OTP verified successfully.",
                    "action": "RESET_PASSWORD",
                    "reset_token": "TEMPORARY_RESET_TOKEN",
                    "expires_in": 600,
                },
            ),
        ],
    )
    def post(self, request, *args, **kwargs):
        serializer = VerifyPasswordResetOTPSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        email = serializer.validated_data["email"]
        code = serializer.validated_data["otp"]

        if _otp_attempts_exhausted("password_reset", email):
            _cache_delete(_otp_cache_key("password_reset", email))

            return Response(
                {"error": "Too many invalid OTP attempts. Please request a new code."},
                status=status.HTTP_429_TOO_MANY_REQUESTS,
            )

        user = User.objects.filter(email__iexact=email).first()

        if user is None or not user.is_active or not user.email_verified:
            _record_otp_failure("password_reset", email)

            return Response(
                {"error": GENERIC_OTP_ERROR},
                status=status.HTTP_400_BAD_REQUEST,
            )

        result = _verify_and_consume_otp("password_reset", email, code)

        if result == "busy":
            return Response(
                {"error": "Verification is already being processed. Please retry."},
                status=status.HTTP_409_CONFLICT,
            )

        if result != "valid":
            attempts = _record_otp_failure("password_reset", email)

            if attempts >= AUTH_OTP_MAX_ATTEMPTS:
                _cache_delete(_otp_cache_key("password_reset", email))

                return Response(
                    {"error": "Too many invalid OTP attempts. Please request a new code."},
                    status=status.HTTP_429_TOO_MANY_REQUESTS,
                )

            return Response(
                {"error": GENERIC_OTP_ERROR},
                status=status.HTTP_400_BAD_REQUEST,
            )

        reset_token = secrets.token_urlsafe(32)

        _cache_set(
            _reset_token_cache_key(reset_token),
            user.pk,
            AUTH_RESET_TOKEN_TTL_SECONDS,
        )

        _cache_delete(_otp_attempts_key("password_reset", email))
        _cache_delete(_otp_cooldown_key("password_reset", email))

        return Response(
            {
                "message": "OTP verified successfully.",
                "action": "RESET_PASSWORD",
                "reset_token": reset_token,
                "expires_in": AUTH_RESET_TOKEN_TTL_SECONDS,
            },
            status=status.HTTP_200_OK,
        )


# ==========================================================
# RESET PASSWORD
# ==========================================================

class ResetPasswordView(NoStoreAPIView):

    @extend_schema(
        tags=["Authentication"],
        summary="Reset account password",
        description=(
            "Changes the account password using the temporary reset token "
            "issued after OTP verification. All outstanding refresh tokens "
            "are blacklisted."
        ),
        request=ResetPasswordSerializer,
        responses={
            200: OpenApiResponse(description="Password reset successful."),
            400: OpenApiResponse(description="Invalid reset token or password."),
            409: OpenApiResponse(description="Reset operation already in progress."),
        },
        examples=[
            OpenApiExample(
                "Password reset request",
                request_only=True,
                value={
                    "reset_token": "TEMPORARY_RESET_TOKEN",
                    "new_password": "New-Example-Password-456!",
                },
            ),
            OpenApiExample(
                "Password reset successful",
                response_only=True,
                value={
                    "message": "Password reset successfully.",
                    "action": "LOGIN",
                },
            ),
        ],
    )
    def post(self, request, *args, **kwargs):
        reset_token = str(request.data.get("reset_token") or "").strip()

        if not reset_token:
            return Response(
                {"reset_token": ["This field is required."]},
                status=status.HTTP_400_BAD_REQUEST,
            )

        token_key = _reset_token_cache_key(reset_token)
        lock_key = _reset_token_lock_key(reset_token)

        user_id = _cache_get(token_key)

        if not user_id:
            return Response(
                {"error": "Invalid or expired reset token."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        if not _cache_add(lock_key, secrets.token_urlsafe(12), timeout=60):
            return Response(
                {"error": "This password reset is already being processed."},
                status=status.HTTP_409_CONFLICT,
            )

        try:
            with transaction.atomic():
                user = User.objects.select_for_update().filter(pk=user_id).first()

                if user is None or not user.is_active or not user.email_verified:
                    return Response(
                        {"error": "Invalid or expired reset token."},
                        status=status.HTTP_400_BAD_REQUEST,
                    )

                serializer = ResetPasswordSerializer(
                    instance=user,
                    data=request.data,
                    context={"verified_user": user},
                )

                serializer.is_valid(raise_exception=True)
                serializer.save()

                _blacklist_user_refresh_tokens(user)

            _cache_delete(token_key)

            return Response(
                {
                    "message": "Password reset successfully.",
                    "action": "LOGIN",
                },
                status=status.HTTP_200_OK,
            )

        finally:
            _cache_delete(lock_key)


# ==========================================================
# MOBILE ACCESS TOKEN REFRESH
# ==========================================================

class MobileTokenRefreshView(NoStoreAPIView):

    @extend_schema(
        tags=["Authentication"],
        summary="Refresh mobile JWT credentials",
        description=(
            "Accepts the refresh token in the JSON request body. "
            "Returns a new access token and a rotated refresh token "
            "according to SimpleJWT configuration."
        ),
        request=LogoutSerializer,
        responses={
            200: OpenApiResponse(description="JWT credentials refreshed."),
            401: OpenApiResponse(description="Refresh token invalid, expired or revoked."),
        },
        examples=[
            OpenApiExample(
                "Refresh request",
                request_only=True,
                value={"refresh": "CURRENT_REFRESH_TOKEN"},
            ),
            OpenApiExample(
                "Refresh response",
                response_only=True,
                value={
                    "access": "NEW_ACCESS_TOKEN",
                    "refresh": "NEW_REFRESH_TOKEN",
                    "token_type": "Bearer",
                    "access_expires_in": 180,
                    "refresh_expires_in": 604800,
                },
            ),
        ],
    )
    def post(self, request, *args, **kwargs):
        serializer = MobileRefreshSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        raw_refresh = serializer.validated_data["refresh"]

        try:
            refresh = RefreshToken(raw_refresh)
            user_id = refresh[api_settings.USER_ID_CLAIM]

            user = User.objects.filter(
                **{api_settings.USER_ID_FIELD: user_id}
            ).first()

            if user is None or not user.is_active or not user.email_verified:
                return Response(
                    {
                        "error": "Your session is no longer valid. Please log in again.",
                        "action": "LOGIN",
                    },
                    status=status.HTTP_401_UNAUTHORIZED,
                )

            refresh_serializer = TokenRefreshSerializer(
                data={"refresh": raw_refresh}
            )

            refresh_serializer.is_valid(raise_exception=True)

            token_data = refresh_serializer.validated_data

        except (TokenError, InvalidToken, serializers.ValidationError, KeyError):
            return Response(
                {
                    "error": "Refresh token is invalid, expired or revoked. Please log in again.",
                    "action": "LOGIN",
                },
                status=status.HTTP_401_UNAUTHORIZED,
            )

        new_refresh = token_data.get("refresh", raw_refresh)

        return Response(
            {
                "message": "Session refreshed successfully.",
                "token_type": "Bearer",
                "access": token_data["access"],
                "refresh": new_refresh,
                "access_expires_in": int(api_settings.ACCESS_TOKEN_LIFETIME.total_seconds()),
                "refresh_expires_in": int(api_settings.REFRESH_TOKEN_LIFETIME.total_seconds()),
            },
            status=status.HTTP_200_OK,
        )


# ==========================================================
# MOBILE LOGOUT
# ==========================================================

class LogoutView(NoStoreAPIView):

    @extend_schema(
        tags=["Authentication"],
        summary="Log out mobile session",
        description=(
            "Accepts the current refresh token, blacklists it and "
            "allows the mobile application to remove its local credentials. "
            "The access token remains valid until its expiry."
        ),
        request=LogoutSerializer,
        responses={
            200: OpenApiResponse(description="Logout successful."),
            400: OpenApiResponse(description="Refresh token is required."),
        },
        examples=[
            OpenApiExample(
                "Logout request",
                request_only=True,
                value={"refresh": "CURRENT_REFRESH_TOKEN"},
            ),
            OpenApiExample(
                "Logout response",
                response_only=True,
                value={
                    "message": "Logged out successfully.",
                    "action": "LOGIN",
                },
            ),
        ],
    )
    def post(self, request, *args, **kwargs):
        serializer = LogoutSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        raw_refresh = serializer.validated_data["refresh"]

        try:
            refresh = RefreshToken(raw_refresh)
            refresh.blacklist()

        except (TokenError, InvalidToken):
            pass

        return Response(
            {
                "message": "Logged out successfully. Remove stored credentials from the device.",
                "action": "LOGIN",
            },
            status=status.HTTP_200_OK,
        )
