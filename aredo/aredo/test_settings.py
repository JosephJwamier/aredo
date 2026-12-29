"""Settings for the automated tests: no .env, no MySQL, no Redis, no real files.

    python manage.py test --settings=aredo.test_settings
"""
import atexit
import os
import shutil
import tempfile

# Set before settings.py runs, so it does not ask for the real secrets
os.environ['SECRET_KEY'] = 'only-for-tests-0123456789-0123456789'
os.environ['DB_PASSWORD'] = 'unused'
os.environ['REDIS_URL'] = ''

from .settings import *  # noqa: E402,F401,F403

DATABASES = {'default': {'ENGINE': 'django.db.backends.sqlite3', 'NAME': ':memory:', 'ATOMIC_REQUESTS': True}}

MEDIA_ROOT = tempfile.mkdtemp(prefix='aredo-test-media-')
atexit.register(shutil.rmtree, MEDIA_ROOT, ignore_errors=True)

# logs/django.log is for the real site
LOGGING = {'version': 1, 'disable_existing_loggers': True}
