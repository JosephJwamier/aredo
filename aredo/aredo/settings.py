"""
Django settings for aredo project - Production
"""

from pathlib import Path
import os
from datetime import timedelta

from django.core.exceptions import ImproperlyConfigured

# Build paths inside the project
BASE_DIR = Path(__file__).resolve().parent.parent


def _load_env_file(path):
    """Load KEY=VALUE lines from a .env file without overriding real env vars.

    Keeps secrets (DB password, SECRET_KEY) out of git. No extra dependency.
    """
    if not path.exists():
        return
    for raw in path.read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, value = line.split('=', 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_env_file(BASE_DIR / '.env')


def env_bool(name, default=False):
    return os.environ.get(name, str(default)).strip().lower() in ('1', 'true', 'yes', 'on')


def env_list(name, default=''):
    return [item.strip() for item in os.environ.get(name, default).split(',') if item.strip()]


def env_required(name):
    value = os.environ.get(name)
    if not value:
        raise ImproperlyConfigured(
            f"Missing required environment variable '{name}'. "
            f"Copy .env.example to .env and fill it in."
        )
    return value


# SECURITY SETTINGS
# DEBUG must never be on in production: it leaks settings, SQL and stack traces.
DEBUG = env_bool('DJANGO_DEBUG', False)
SECRET_KEY = os.environ.get('SECRET_KEY') or (
    'django-insecure-dev-only-key' if DEBUG else env_required('SECRET_KEY')
)

ALLOWED_HOSTS = env_list(
    'DJANGO_ALLOWED_HOSTS',
    'api.aredo.org,aredo.org,www.aredo.org,127.0.0.1,localhost,31.97.77.219',
)

# Security Headers
SECURE_SSL_REDIRECT = False
SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SECURE_BROWSER_XSS_FILTER = True
SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
X_FRAME_OPTIONS = 'DENY'

# INSTALLED APPS
INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'rest_framework',
    'rest_framework_simplejwt',
    'aredoapp',
    'django_filters',
    'drf_yasg',
    'corsheaders',
]

# Lets logout revoke the refresh token. Needs `python manage.py migrate` once:
# with the app on and its tables missing, login fails with a 500.
JWT_BLACKLIST = env_bool('JWT_BLACKLIST', True)
if JWT_BLACKLIST:
    INSTALLED_APPS.append('rest_framework_simplejwt.token_blacklist')

# CUSTOM USER MODEL
AUTH_USER_MODEL = 'aredoapp.Users'

# MIDDLEWARE
MIDDLEWARE = [
    'corsheaders.middleware.CorsMiddleware',
    'django.middleware.security.SecurityMiddleware',
    # Sessions must run before CSRF/auth (Django's documented order)
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

# CORS: only our own sites may call the API from a browser
CORS_ALLOWED_ORIGINS = env_list(
    'CORS_ALLOWED_ORIGINS',
    'https://aredo.org,https://www.aredo.org,http://localhost:3000,http://127.0.0.1:3000',
)
CORS_ALLOW_CREDENTIALS = True
CSRF_TRUSTED_ORIGINS = CORS_ALLOWED_ORIGINS

# ROOT URL CONFIG
ROOT_URLCONF = 'aredo.urls'

# TEMPLATES
TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [],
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

WSGI_APPLICATION = 'aredo.wsgi.application'

# DATABASE - Optimized MySQL
DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.mysql',
        # Credentials come from the environment / .env, never from git
        'NAME': os.environ.get('DB_NAME', 'aredo_db'),
        'USER': os.environ.get('DB_USER', 'aredo_user'),
        'PASSWORD': env_required('DB_PASSWORD'),
        'HOST': os.environ.get('DB_HOST', '127.0.0.1'),
        'PORT': os.environ.get('DB_PORT', '3306'),
        'CONN_MAX_AGE': 600,
        'OPTIONS': {
            'charset': 'utf8mb4',
            'init_command': "SET sql_mode='STRICT_TRANS_TABLES'",
            'connect_timeout': 10,
        },
        'ATOMIC_REQUESTS': True,
    }
}

# CACHING
# The login/register limits keep their counters in this cache, so in
# production it must be shared by every gunicorn worker. A per-process
# LocMemCache splits the count across workers and the limit never triggers.
REDIS_URL = os.environ.get('REDIS_URL', '').strip()
if REDIS_URL:
    CACHES = {
        'default': {
            'BACKEND': 'django.core.cache.backends.redis.RedisCache',
            'LOCATION': REDIS_URL,
            'KEY_PREFIX': 'aredo',
            # Fail fast: a stuck Redis must not hold requests (throttles fail open)
            'OPTIONS': {'socket_connect_timeout': 1, 'socket_timeout': 1},
        }
    }
else:
    # Development only: one process, so local memory is enough
    CACHES = {
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    }

# Session Storage in Database
SESSION_ENGINE = 'django.contrib.sessions.backends.db'

# STATIC & MEDIA FILES
STATIC_URL = '/static/'
STATIC_ROOT = os.path.join(BASE_DIR, 'staticfiles')
MEDIA_URL = '/media/'
MEDIA_ROOT = os.path.join(BASE_DIR, 'media')

# PASSWORD VALIDATION
AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'},
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator'},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
]

# INTERNATIONALIZATION
LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'UTC'
USE_I18N = True
USE_TZ = True

# DEFAULT PRIMARY KEY
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

# REST FRAMEWORK CONFIGURATION
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': (
        'rest_framework_simplejwt.authentication.JWTAuthentication',
    ),
    'DEFAULT_PAGINATION_CLASS': 'rest_framework.pagination.PageNumberPagination',
    'PAGE_SIZE': 20,
    'DEFAULT_FILTER_BACKENDS': [
        'django_filters.rest_framework.DjangoFilterBackend',
        'rest_framework.filters.SearchFilter',
        'rest_framework.filters.OrderingFilter',
    ],
    'DEFAULT_THROTTLE_CLASSES': [
        'aredoapp.throttling.AnonRateThrottle',
        'aredoapp.throttling.UserRateThrottle',
    ],
    # Trusted proxies in front of Django (production: nginx = 1). DRF then
    # takes the client IP from the last X-Forwarded-For entry, the one nginx
    # writes. Unset, DRF keys the limits on the whole header, which the client
    # controls, so every made-up IP got a fresh limit.
    'NUM_PROXIES': int(os.environ['NUM_PROXIES']) if os.environ.get('NUM_PROXIES') else None,
    'DEFAULT_THROTTLE_RATES': {
        'anon': '1000/hour',
        'user': '10000/hour',
        # Scoped limits for sensitive endpoints (password guessing / spam accounts).
        # Kept generous because many Iraqi students share one carrier IP (CGNAT).
        'login': os.environ.get('THROTTLE_LOGIN', '20/minute'),
        'register': os.environ.get('THROTTLE_REGISTER', '30/hour'),
    },
}

# Serve uploaded media through Django (current production behaviour).
# Set SERVE_MEDIA=false once nginx serves /media/ directly.
SERVE_MEDIA = env_bool('SERVE_MEDIA', True)

# JWT AUTHENTICATION
SIMPLE_JWT = {
    # Short-lived access token; the Next.js site refreshes it automatically.
    'ACCESS_TOKEN_LIFETIME': timedelta(minutes=int(os.environ.get('JWT_ACCESS_MINUTES', '30'))),
    'REFRESH_TOKEN_LIFETIME': timedelta(days=7),
    'ROTATE_REFRESH_TOKENS': False,
    'BLACKLIST_AFTER_ROTATION': False,
    'AUTH_HEADER_TYPES': ('Bearer',),
    'AUTH_TOKEN_CLASSES': ('rest_framework_simplejwt.tokens.AccessToken',),
}

# SWAGGER SETTINGS
# API docs are staff-only in production (log in at /admin/ first).
SWAGGER_PUBLIC = env_bool('SWAGGER_PUBLIC', DEBUG)
SWAGGER_SETTINGS = {
    'USE_SESSION_AUTH': True,
    'LOGIN_URL': '/admin/login/',
    'LOGOUT_URL': '/admin/logout/',
    'SECURITY_DEFINITIONS': {
        'Bearer': {
            'type': 'apiKey',
            'in': 'header',
            'name': 'Authorization',
            'description': "JWT Authorization header. Example: Bearer <your_token>",
        }
    },
}

# LOGGING
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'verbose': {
            'format': '{levelname} {asctime} {module} {process:d} {thread:d} {message}',
            'style': '{',
        },
    },
    'handlers': {
        'file': {
            'level': 'ERROR',
            'class': 'logging.handlers.RotatingFileHandler',
            'filename': os.path.join(BASE_DIR, 'logs', 'django.log'),
            'maxBytes': 1024 * 1024 * 15,
            'backupCount': 10,
            'formatter': 'verbose',
        },
        'console': {
            'level': 'INFO',
            'class': 'logging.StreamHandler',
            'formatter': 'verbose',
        },
    },
    'root': {
        'handlers': ['file', 'console'],
        'level': 'INFO',
    },
}