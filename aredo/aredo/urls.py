from django.contrib import admin
from django.urls import path, include
from django.conf import settings
from django.conf.urls.static import static
from rest_framework import permissions
from django.urls import re_path
from django.views.static import serve as serve_media
from drf_yasg.views import get_schema_view
from drf_yasg import openapi
from rest_framework.authentication import SessionAuthentication
from rest_framework_simplejwt.authentication import JWTAuthentication
import os



schema_view = get_schema_view(
    openapi.Info(
        title="Aredo API",
        default_version='v1',
        description="API for user submissions with JWT",
    ),
    public=settings.SWAGGER_PUBLIC,
    permission_classes=(permissions.AllowAny,) if settings.SWAGGER_PUBLIC else (permissions.IsAdminUser,),
    authentication_classes=[] if settings.SWAGGER_PUBLIC else [SessionAuthentication, JWTAuthentication],
)

# Types a browser may show inline. Anything else is sent as a download, and
# nosniff stops the browser from guessing a type, so an uploaded file can
# never run as a page on this domain.
INLINE_MEDIA_EXTENSIONS = {'.pdf', '.jpg', '.jpeg', '.png', '.gif', '.webp'}


def serve_media_safely(request, path, document_root=None):
    response = serve_media(request, path, document_root=document_root)
    response['X-Content-Type-Options'] = 'nosniff'
    if os.path.splitext(path)[1].lower() not in INLINE_MEDIA_EXTENSIONS:
        response['Content-Disposition'] = 'attachment'
    return response




urlpatterns = [
    path('admin/', admin.site.urls),
    path('api/', include('aredoapp.urls')),

    # Swagger JSON and UI:
    re_path(r'^swagger(?P<format>\.json|\.yaml)$', schema_view.without_ui(cache_timeout=0),
                          name='schema-json'),
    path('swagger/', schema_view.with_ui('swagger', cache_timeout=0), name='schema-swagger-ui'),

    # ReDoc (optional):
    path('redoc/', schema_view.with_ui('redoc', cache_timeout=0), name='schema-redoc'),
]

# static() only works while DEBUG=True. Now that DEBUG is off in production,
# keep serving uploads (university images, news images, PDFs) explicitly
# until nginx is configured to serve MEDIA_ROOT itself.
if settings.SERVE_MEDIA:
    media_prefix = settings.MEDIA_URL.lstrip('/')
    urlpatterns += [
        re_path(rf'^{media_prefix}(?P<path>.*)$', serve_media_safely, {'document_root': settings.MEDIA_ROOT}),
    ]
elif settings.DEBUG:
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
