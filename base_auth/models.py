import uuid

from django.conf import settings
from django.contrib.auth.models import AbstractBaseUser, BaseUserManager, PermissionsMixin
from django.core.exceptions import ValidationError
from django.db import models
from django.utils import timezone


class CustomUserManager(BaseUserManager):
    def create_user(self, email, full_name, password=None, **kwargs):
        if not email:
            raise ValueError("Email is Required")

        if not full_name:
            raise ValueError("Full name is required.")

        email = self.normalize_email(email)
        user = self.model(email=email, full_name=full_name, **kwargs)
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_superuser(self, email, full_name, password=None, **kwargs):
        kwargs.setdefault("is_staff", True)
        kwargs.setdefault("is_superuser", True)
        kwargs.setdefault("is_active", True)

        if kwargs.get("is_staff") is not True:
            raise ValueError("Superuser must have is_staff=True.")

        if kwargs.get("is_superuser") is not True:
            raise ValueError("Superuser must have is_superuser=True.")

        if kwargs.get("is_active") is not True:
            raise ValueError("Superuser must have is_active=True.")

        return self.create_user( email=email, full_name=full_name, password=password, **kwargs)


class CustomUser(AbstractBaseUser, PermissionsMixin):
    email = models.EmailField(unique=True)
    full_name = models.CharField(max_length=40)
    phone_number = models.CharField( max_length=20, null=True, blank=True, unique=True)
    google_sub = models.CharField(max_length=255, unique=True, null=True, blank=True, editable=False)
    is_active = models.BooleanField(default=False)
    is_staff = models.BooleanField(default=False)
    email_verified = models.BooleanField(default=False, db_index=True)

    password_changed_at = models.DateTimeField(null=True, blank=True, db_index=True)
    account_deleted_at = models.DateTimeField(null=True, blank=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = CustomUserManager()

    USERNAME_FIELD = "email"
    REQUIRED_FIELDS = ["full_name"]

    class Meta:
        permissions = [
            ("view_api_documentation", "Can view API documentation"),
        ]
    def save(self, *args, **kwargs):
        """Track every persisted password change."""

        update_fields = kwargs.get("update_fields")
        password_is_being_saved = ( update_fields is None or "password" in update_fields)

        if not self.pk and self.password and not self.password_changed_at:
            self.password_changed_at = timezone.now()

        elif self.pk and password_is_being_saved:
            previous_password = (type(self).objects.filter(pk=self.pk).values_list("password", flat=True).first())

            if (previous_password is not None and previous_password != self.password):
                self.password_changed_at = timezone.now()

                if update_fields is not None:
                    kwargs["update_fields"] = (set(update_fields) | {"password_changed_at"})

        return super().save(*args, **kwargs)

    def get_full_name(self):
        return self.full_name.strip()

    def get_short_name(self):
        return self.full_name.strip()


    def __str__(self):
        return f'{self.email} by {self.full_name}' 