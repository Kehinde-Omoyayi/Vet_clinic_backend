import os
from datetime import timedelta
from pathlib import Path

from decouple import Csv, config
from django.core.exceptions import ImproperlyConfigured

import dj_database_url


AUTH_USER_MODEL = "base_auth.CustomUser"

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = config("SECRET_KEY")

ENVIRONMENT = config("ENVIRONMENT")

DEBUG = config("DEBUG", cast=bool)

ALLOWED_HOSTS = config("ALLOWED_HOSTS", cast=Csv())

CSRF_TRUSTED_ORIGINS = config("CSRF_TRUSTED_ORIGINS", cast=Csv())


INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    "base_auth",

    "phonenumber_field",
    "rest_framework",
    'rest_framework_simplejwt',
    'rest_framework_simplejwt.token_blacklist',
    "drf_spectacular",
    "django_filters",
    'silk',
]


MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    'silk.middleware.SilkyMiddleware',
]

ROOT_URLCONF = 'vet_api.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [BASE_DIR / "templates"],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

WSGI_APPLICATION = 'vet_api.wsgi.application'


DATABASE_URL = config("DATABASE_URL", default="").strip()

if DATABASE_URL:
    database_config = dj_database_url.parse(DATABASE_URL, conn_max_age=600, conn_health_checks=True)
    database_config.setdefault("OPTIONS", {})
    database_config["OPTIONS"].setdefault("sslmode", "require")

    DATABASES = {"default": database_config}

elif DEBUG:
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": BASE_DIR / "db.sqlite3",
        }
    }

else:
    raise ImproperlyConfigured(
        "DATABASE_URL must be configured in production."
    )



PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
]


REDIS_CACHE_URL = config("REDIS_CACHE_URL", default="").strip()

if not REDIS_CACHE_URL:
    raise ImproperlyConfigured("REDIS_CACHE_URL must be configured.")

if not DEBUG and REDIS_CACHE_URL.startswith(("redis://127.0.0.1", "redis://localhost")):
    raise ImproperlyConfigured("Production Redis cannot use localhost.")

CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.redis.RedisCache",
        "LOCATION": REDIS_CACHE_URL,
        "KEY_PREFIX": "vet_api",
    }
}



AUTH_PASSWORD_VALIDATORS = [
    {
        'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator',
    },
]


REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "rest_framework_simplejwt.authentication.JWTAuthentication",
    ],

    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.IsAuthenticated",
    ],

    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
}


SPECTACULAR_SETTINGS = {
    "TITLE": "Veterinary API",
    "DESCRIPTION": "Api for Development",

    "VERSION": "1.0.0",

    "SERVE_INCLUDE_SCHEMA": False,

    "COMPONENT_SPLIT_REQUEST": True,

    "SCHEMA_PATH_PREFIX": r"/api/v[0-9]",

    "REDOC_DIST": "https://cdn.jsdelivr.net/npm/redoc@2.5.4",

    "SERVE_PERMISSIONS": [
        "base_auth.permissions.CanViewAPIDocumentation",
    ],
    "SERVE_AUTHENTICATION": [
        "rest_framework.authentication.SessionAuthentication",
    ],
    "SERVE_PUBLIC": True,
    "SERVE_INCLUDE_SCHEMA": False,
}

if DEBUG:
    JWT_KEY_DIRECTORY = BASE_DIR / "secrets"
else:
    JWT_KEY_DIRECTORY = Path("/etc/secrets")


JWT_PRIVATE_KEY_PATH = JWT_KEY_DIRECTORY / "jwt_private.pem"
JWT_PUBLIC_KEY_PATH = JWT_KEY_DIRECTORY / "jwt_public.pem"


if not JWT_PRIVATE_KEY_PATH.is_file():
    raise ImproperlyConfigured("JWT private key file is missing.")

if not JWT_PUBLIC_KEY_PATH.is_file():
    raise ImproperlyConfigured("JWT public key file is missing.")


JWT_PRIVATE_KEY = JWT_PRIVATE_KEY_PATH.read_text(encoding="utf-8")
JWT_PUBLIC_KEY = JWT_PUBLIC_KEY_PATH.read_text(encoding="utf-8")



SIMPLE_JWT = {
    "ACCESS_TOKEN_LIFETIME": timedelta(minutes=3),
    "REFRESH_TOKEN_LIFETIME": timedelta(days=7),

    "ROTATE_REFRESH_TOKENS": True,
    "BLACKLIST_AFTER_ROTATION": True,

    "ALGORITHM": "RS256",
    "SIGNING_KEY": JWT_PRIVATE_KEY,
    "VERIFYING_KEY": JWT_PUBLIC_KEY,

    "AUTH_HEADER_TYPES": ("Bearer",),
    "UPDATE_LAST_LOGIN": False,
}

# AUTHENTICATION
GOOGLE_OAUTH_CLIENT_ID = config("GOOGLE_OAUTH_CLIENT_ID", default="").strip()

# EMAIL

EMAIL_BACKEND = config("EMAIL_BACKEND", default="django.core.mail.backends.smtp.EmailBackend")
EMAIL_HOST = config("EMAIL_HOST", default="smtp.gmail.com")
EMAIL_PORT = config("EMAIL_PORT", default=465, cast=int)
EMAIL_USE_SSL = config("EMAIL_USE_SSL", default=True, cast=bool)
EMAIL_USE_TLS = config("EMAIL_USE_TLS", default=False, cast=bool)
EMAIL_HOST_USER = config("EMAIL_HOST_USER", default="")
EMAIL_HOST_PASSWORD = config("EMAIL_HOST_PASSWORD", default="")
DEFAULT_FROM_EMAIL = config( "DEFAULT_FROM_EMAIL", default=EMAIL_HOST_USER or "no-reply@example.com")
EMAIL_TIMEOUT = config("EMAIL_TIMEOUT", default=10, cast=float)


STATIC_URL = "/static/"
STATICFILES_DIRS = [
    BASE_DIR / "static"
] if (BASE_DIR / "static").exists() else []
STATIC_ROOT = BASE_DIR / "staticfiles"

MEDIA_URL = "media/"
MEDIA_ROOT = os.path.join(BASE_DIR, "media")
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {
        "BACKEND": (
            "django.contrib.staticfiles.storage.StaticFilesStorage"
            if DEBUG
            else "whitenoise.storage.CompressedManifestStaticFilesStorage"
        )
    },
}

LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'UTC'
USE_I18N = True
USE_TZ = True
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

# CELERY CONFIGURATION
CELERY_BROKER_URL = config("CELERY_BROKER_URL", default=REDIS_CACHE_URL).strip()

if not CELERY_BROKER_URL:
    raise ImproperlyConfigured("CELERY_BROKER_URL must be configured.")

if not DEBUG and CELERY_BROKER_URL.startswith(("redis://127.0.0.1", "redis://localhost")):
    raise ImproperlyConfigured("Production Celery broker cannot use localhost.")

CELERY_RESULT_BACKEND = None

CELERY_TASK_IGNORE_RESULT = True
CELERY_TASK_SERIALIZER = "json"
CELERY_RESULT_SERIALIZER = "json"
CELERY_ACCEPT_CONTENT = ["json"]

CELERY_TIMEZONE = TIME_ZONE
CELERY_ENABLE_UTC = True

CELERY_BROKER_CONNECTION_RETRY_ON_STARTUP = True





