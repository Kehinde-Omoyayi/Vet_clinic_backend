from django.urls import path

from .views import (
    RegisterView,
    ResendRegistrationOTPView,
    VerifyRegistrationOTPView,
    LoginView,
    GoogleLoginView,
    ForgotPasswordView,
    VerifyPasswordResetOTPView,
    ResetPasswordView,
    MobileTokenRefreshView,
    LogoutView,
)


urlpatterns = [
    path("register/", RegisterView.as_view(), name="register"),
    path("resend-registration-otp/", ResendRegistrationOTPView.as_view(), name="resend-registration-otp"),
    path("verify-registration-otp/", VerifyRegistrationOTPView.as_view(), name="verify-registration-otp"),

    path("login/", LoginView.as_view(), name="login"),
    path("google/", GoogleLoginView.as_view(), name="google-login"),

    path("forgot-password/", ForgotPasswordView.as_view(), name="forgot-password"),
    path("verify-password-reset-otp/", VerifyPasswordResetOTPView.as_view(), name="verify-password-reset-otp"),
    path("reset-password/", ResetPasswordView.as_view(), name="reset-password"),

    path("refresh/", MobileTokenRefreshView.as_view(), name="token-refresh"),
    path("logout/", LogoutView.as_view(), name="logout"),
]