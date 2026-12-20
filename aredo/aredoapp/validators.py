"""Validation helpers shared by serializers and views.

Uploaded files are checked by content, not only by the name or the
Content-Type the client sends: both are chosen by the uploader, and the
web server later picks the response type from the file extension. A file
named "cv.html" uploaded as an application's PDF would otherwise be served
from api.aredo.org as a web page.
"""
import os
import re

from rest_framework import serializers

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB
IMAGE_EXTENSIONS = ('.jpg', '.jpeg', '.png', '.gif', '.webp')

# Arabic-Indic (٠-٩) and Persian (۰-۹) digits → ASCII.
_DIGITS = str.maketrans('٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹', '01234567890123456789')
_IRAQI_MOBILE = re.compile(r'^07\d{9}$')


def _read_head(uploaded_file, size=8):
    uploaded_file.seek(0)
    head = uploaded_file.read(size)
    uploaded_file.seek(0)
    return head


def validate_pdf_upload(uploaded_file):
    """Accept only real PDF files up to MAX_UPLOAD_BYTES."""
    if not uploaded_file:
        return uploaded_file
    ext = os.path.splitext(uploaded_file.name or '')[1].lower()
    if ext != '.pdf':
        raise serializers.ValidationError('يجب أن يكون الملف بصيغة PDF.')
    if uploaded_file.size > MAX_UPLOAD_BYTES:
        raise serializers.ValidationError('حجم الملف أكبر من 10 ميغابايت.')
    if not _read_head(uploaded_file, 5).startswith(b'%PDF-'):
        raise serializers.ValidationError('الملف ليس PDF صالحاً.')
    return uploaded_file


def is_pdf_content(uploaded_file):
    return _read_head(uploaded_file, 5).startswith(b'%PDF-')


def validate_image_upload(uploaded_file):
    """Accept only decodable raster images with a known extension."""
    ext = os.path.splitext(uploaded_file.name or '')[1].lower()
    if ext not in IMAGE_EXTENSIONS:
        raise serializers.ValidationError(
            f"صيغة الصورة غير مدعومة. المسموح: {', '.join(IMAGE_EXTENSIONS)}")
    if uploaded_file.size > MAX_UPLOAD_BYTES:
        raise serializers.ValidationError('حجم الصورة أكبر من 10 ميغابايت.')
    from PIL import Image
    try:
        uploaded_file.seek(0)
        with Image.open(uploaded_file) as img:
            img.verify()
    except Exception:
        raise serializers.ValidationError('الملف ليس صورة صالحة.')
    finally:
        uploaded_file.seek(0)
    return uploaded_file


def normalize_iraqi_phone(raw):
    """Return the 07XXXXXXXXX form of an Iraqi mobile number.

    Accepts Arabic/Persian digits, spaces, dashes and the +964 / 00964 / 964
    country prefixes. Input that does not look like an Iraqi mobile number is
    returned cleaned but otherwise unchanged, so callers decide what to do.
    """
    if raw is None:
        return raw
    digits = re.sub(r'[\s\-()]', '', str(raw).translate(_DIGITS))
    for prefix in ('+964', '00964', '964'):
        if digits.startswith(prefix):
            rest = digits[len(prefix):]
            digits = rest if rest.startswith('0') else '0' + rest
            break
    return digits


def is_valid_iraqi_mobile(phone):
    return bool(phone) and bool(_IRAQI_MOBILE.match(phone))
