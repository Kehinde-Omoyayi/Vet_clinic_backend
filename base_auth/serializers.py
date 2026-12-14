
import re

from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import make_password
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError

from rest_framework import serializers


User = get_user_model()


# ==========================================================
# REGISTRATION
# ==========================================================

class RegisterSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, min_length=6, max_length=128, trim_whitespace=False)

    phone_number = serializers.CharField(max_length=20, required=True, allow_blank=False, trim_whitespace=True)

    class Meta:
        model = User
        fields = ("id", "full_name", "email", "phone_number", "password")
        read_only_fields = ("id",)

    def validate_full_name(self, value):
        value = " ".join(value.split())

        if len(value) < 2:
            raise serializers.ValidationError("Please provide a valid full name.")

        return value

    def validate_email(self, value):
        email = value.strip().casefold()

        if User.objects.filter(email__iexact=email).exists():
            raise serializers.ValidationError("An account with this email already exists.")

        return email

    def validate_phone_number(self, value):
        phone = value.strip()

        if not re.fullmatch(r"\+[1-9]\d{7,14}", phone):
            raise serializers.ValidationError("Enter a valid international phone number.")

        if User.objects.filter(phone_number=phone).exists():
            raise serializers.ValidationError("An account with this phone number already exists.")

        return phone

    def validate(self, attrs):
        candidate_user = User(
            email=attrs["email"],
            full_name=attrs["full_name"],
        )

        try:
            validate_password(attrs["password"], user=candidate_user)
        except DjangoValidationError as exc:
            raise serializers.ValidationError({"password": list(exc.messages)})

        return attrs

    def create(self, validated_data):
        password = validated_data.pop("password")

        return User.objects.create_user(password=password, **validated_data)


# ==========================================================
# REGISTRATION OTP
# ==========================================================

class VerifyRegistrationOTPSerializer(serializers.Serializer):
    email = serializers.EmailField()
    otp = serializers.CharField(min_length=6, max_length=6, trim_whitespace=False)

    def validate_email(self, value):
        return value.strip().casefold()

    def validate_otp(self, value):
        if not re.fullmatch(r"\d{6}", value):
            raise serializers.ValidationError("OTP must contain exactly six digits.")

        return value


class ResendRegistrationOTPSerializer(serializers.Serializer):
    email = serializers.EmailField()

    def validate_email(self, value):
        return value.strip().casefold()


# ==========================================================
# GOOGLE AUTHENTICATION
# ==========================================================

class GoogleOAuthSerializer(serializers.Serializer):
    credential = serializers.CharField(write_only=True, trim_whitespace=False)


# ==========================================================
# LOGIN
# ==========================================================

class LoginSerializer(serializers.Serializer):
    email = serializers.EmailField()
    password = serializers.CharField(write_only=True, trim_whitespace=False)

    def validate_email(self, value):
        return value.strip().casefold()

    def validate(self, attrs):
        user = User.objects.filter(email__iexact=attrs["email"]).first()

        if user is None:
            make_password(attrs["password"])
            raise serializers.ValidationError("Invalid email or password.")

        if not user.check_password(attrs["password"]):
            raise serializers.ValidationError("Invalid email or password.")

        return {"user": user}


# ==========================================================
# FORGOT PASSWORD
# ==========================================================

class ForgotPasswordSerializer(serializers.Serializer):
    email = serializers.EmailField()

    def validate_email(self, value):
        return value.strip().casefold()


# ==========================================================
# PASSWORD RESET OTP
# ==========================================================

class VerifyPasswordResetOTPSerializer(serializers.Serializer):
    email = serializers.EmailField()
    otp = serializers.CharField(min_length=6, max_length=6, trim_whitespace=False)

    def validate_email(self, value):
        return value.strip().casefold()

    def validate_otp(self, value):
        if not re.fullmatch(r"\d{6}", value):
            raise serializers.ValidationError("OTP must contain exactly six digits.")

        return value


# ==========================================================
# RESET PASSWORD
# ==========================================================

class ResetPasswordSerializer(serializers.Serializer):
    reset_token = serializers.CharField(write_only=True, trim_whitespace=False)
    new_password = serializers.CharField(write_only=True, min_length=6, max_length=128, trim_whitespace=False)

    def validate(self, attrs):
        user = self.context.get("verified_user")

        if user is None or self.instance is None or self.instance.pk != user.pk:
            raise serializers.ValidationError("Successful OTP verification is required.")

        if not user.is_active or not user.email_verified:
            raise serializers.ValidationError("This account cannot reset its password.")

        try:
            validate_password(attrs["new_password"], user=user)
        except DjangoValidationError as exc:
            raise serializers.ValidationError({"new_password": list(exc.messages)})

        return attrs

    def update(self, instance, validated_data):
        instance.set_password(validated_data["new_password"])
        instance.save(update_fields=["password"])

        return instance


# ==========================================================
# MOBILE TOKEN REFRESH
# ==========================================================

class MobileRefreshSerializer(serializers.Serializer):
    refresh = serializers.CharField(write_only=True, trim_whitespace=False)


# ==========================================================
# MOBILE LOGOUT
# ==========================================================

class LogoutSerializer(serializers.Serializer):
    refresh = serializers.CharField(write_only=True, trim_whitespace=False)
