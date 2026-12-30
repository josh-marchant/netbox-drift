"""
External collector API. Authenticated by the data source's own token (Authorization: Bearer drift_<token>), which can
only ingest for that source. Nothing heavy runs in the request: snapshots are stored and processing is queued.
"""
import json
import time
import zlib

from django.core.cache import cache
from django.shortcuts import get_object_or_404
from rest_framework import authentication, exceptions, status
from rest_framework.permissions import AllowAny, BasePermission
from rest_framework.response import Response
from rest_framework.views import APIView

from netbox.context import current_request
from utilities.request import get_client_ip

from ..choices import DataSourceTypeChoices
from ..constants import TOKEN_PREFIX, plugin_setting
from ..ingestion import loader
from ..ingestion.schema import ENVELOPE_SCHEMA, MAX_DEPTH
from ..models import DataSource, Snapshot


class IngestPrincipal:
    """The authenticated identity for an ingestion request: one data source, nothing else."""

    is_authenticated = True
    is_active = True
    is_anonymous = False
    is_staff = is_superuser = False

    def __init__(self, source):
        self.source = source
        self.pk = self.id = None
        self.username = f"drift-source:{source.name}"

    def has_perm(self, *args, **kwargs):
        return False

    def __str__(self):
        return self.username


class SourceTokenAuthentication(authentication.BaseAuthentication):
    keyword = "Bearer"

    def authenticate(self, request):
        header = authentication.get_authorization_header(request).decode("latin-1").split()
        if not header or header[0] != self.keyword:
            return None
        if len(header) != 2 or not header[1].startswith(TOKEN_PREFIX):
            raise exceptions.AuthenticationFailed("Invalid token.")
        token = header[1]
        source = DataSource.objects.filter(token_hash=DataSource.hash_token(token)).first()
        if source is None or not source.check_token(token):
            raise exceptions.AuthenticationFailed("Invalid token.")
        if not source.enabled or source.type != DataSourceTypeChoices.EXTERNAL:
            raise exceptions.PermissionDenied("This data source is disabled or does not accept ingestion.")
        client_ip = get_client_ip(request._request) if hasattr(request, "_request") else None
        if not source.source_ip_allowed(str(client_ip) if client_ip else ""):
            raise exceptions.PermissionDenied("Source address not allowed for this token.")
        return IngestPrincipal(source), source

    def authenticate_header(self, request):
        return self.keyword


class IsIngestor(BasePermission):
    message = "A data source ingestion token is required."

    def has_permission(self, request, view):
        if not isinstance(request.user, IngestPrincipal):
            return False
        if plugin_setting("ingest_require_https") and not request.is_secure():
            self.message = "HTTPS is required for ingestion."
            return False
        return True


class RateLimited(exceptions.Throttled):
    pass


def _rate_limit(source):
    limit = int(plugin_setting("ingest_rate_per_minute") or 0)
    if limit <= 0:
        return
    window = int(time.time() // 60)
    key = f"netbox_drift:ingest:{source.pk}:{window}"
    try:
        count = cache.incr(key)
    except ValueError:
        cache.set(key, 1, 90)
        count = 1
    if count > limit:
        raise RateLimited(wait=60 - int(time.time()) % 60)


def _read_body(request, limit):
    """
    The raw body, up to `limit` bytes. Read from the stream: request.body stops at DATA_UPLOAD_MAX_MEMORY_SIZE (2.5 MB
    unless changed for the whole of NetBox) long before ingest_max_bytes.
    """
    if hasattr(request, "_body"):  # something before the view has read it already
        raw = request._body
    else:
        try:
            declared = int(request.META.get("CONTENT_LENGTH") or 0)
        except ValueError:
            declared = 0
        if declared > limit:
            raise PayloadTooLarge()
        raw = request._body = request.read(limit + 1)  # kept as request.body for anything that asks later
    if len(raw) > limit:
        raise PayloadTooLarge()
    return raw


def _read_json(request):
    """Read the (optionally gzip-compressed) JSON body with a hard size limit."""
    limit = int(plugin_setting("ingest_max_bytes") or 10 * 1024 * 1024)
    raw = _read_body(request._request, limit)
    if (request.headers.get("Content-Encoding") or "").lower() == "gzip":
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            raw = decompressor.decompress(raw, limit + 1)
        except zlib.error:
            raise exceptions.ParseError("Invalid gzip body.")
        if len(raw) > limit or decompressor.unconsumed_tail:
            raise PayloadTooLarge()
    try:
        return json.loads(raw or b"null")
    except (ValueError, UnicodeDecodeError) as exc:
        raise exceptions.ParseError(f"Invalid JSON: {exc}")
    except RecursionError:
        raise loader.IngestError([{"pointer": "", "message": f"Nested more than {MAX_DEPTH} levels deep."}])


class PayloadTooLarge(exceptions.APIException):
    status_code = status.HTTP_413_REQUEST_ENTITY_TOO_LARGE
    default_detail = ("Payload too large for single-shot ingestion. Use the chunked endpoints: POST ingest/snapshots/, "
                      "then ingest/snapshots/{id}/observations/ and ingest/snapshots/{id}/commit/.")


class _NoChangeLog:
    """Ingestion writes plugin data only; keep it out of NetBox's change log (the principal is not a NetBox user)."""

    def __enter__(self):
        self.token = current_request.set(None)

    def __exit__(self, *exc):
        current_request.reset(self.token)


class IngestBaseView(APIView):
    authentication_classes = [SourceTokenAuthentication]
    permission_classes = [IsIngestor]

    @property
    def source(self):
        return self.request.auth

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        _rate_limit(request.auth)

    def handle_exception(self, exc):
        if isinstance(exc, (loader.IngestError, exceptions.ParseError, PayloadTooLarge)):
            self.record_rejection(exc)
        if isinstance(exc, loader.IngestError):
            return Response({"errors": exc.errors}, status=exc.status)
        return super().handle_exception(exc)

    def record_rejection(self, exc):
        """Remember the rejection on the source, for the data source error emails (alerts/system.py)."""
        from django.utils import timezone

        from ..secrets.masking import sanitise

        source = getattr(self.request, "auth", None)
        if not isinstance(source, DataSource):
            return  # not authenticated as a source: nothing to attribute it to
        if isinstance(exc, loader.IngestError):
            first = (exc.errors or [{}])[0]
            message = f"{first.get('pointer') or '/'}: {first.get('message', '')}" if isinstance(first, dict) \
                else str(first)
            if len(exc.errors or []) > 1:
                message += f" (and {len(exc.errors) - 1} more)"
        else:
            message = str(getattr(exc, "detail", exc))
        DataSource.objects.filter(pk=source.pk).update(last_rejected_at=timezone.now(),
                                                       last_rejected_message=sanitise(message)[:500])

    def own_snapshot(self, pk):
        return get_object_or_404(Snapshot, pk=pk, data_source=self.source)


class IngestView(IngestBaseView):
    """POST: single-shot snapshot (up to ingest_max_bytes, gzip accepted)."""

    def post(self, request):
        document = _read_json(request)
        with _NoChangeLog():
            snapshot, created = loader.create_snapshot(self.source, document)
            if created:
                loader.queue_processing(snapshot)
        return Response(snapshot.status_payload(), status=status.HTTP_202_ACCEPTED if created else status.HTTP_200_OK)


class ChunkedOpenView(IngestBaseView):
    """POST: open a chunked snapshot with an envelope that has no observations."""

    def post(self, request):
        document = _read_json(request)
        if isinstance(document, dict) and document.get("observations"):
            raise loader.IngestError([{"pointer": "/observations",
                                       "message": "Send observations to the observations endpoint."}])
        with _NoChangeLog():
            snapshot, created = loader.create_snapshot(self.source, document, chunked=True)
        return Response(snapshot.status_payload(), status=status.HTTP_201_CREATED if created else status.HTTP_200_OK)


class ChunkedObservationsView(IngestBaseView):
    """POST: add a batch of observations to an open chunked snapshot."""

    def post(self, request, pk):
        snapshot = self.own_snapshot(pk)
        document = _read_json(request)
        with _NoChangeLog():
            snapshot = loader.append_observations(snapshot, document, int(plugin_setting("ingest_batch_max") or 5000))
        return Response(snapshot.status_payload(), status=status.HTTP_202_ACCEPTED)


class ChunkedCommitView(IngestBaseView):
    """POST: close a chunked snapshot and queue it for processing."""

    def post(self, request, pk):
        snapshot = self.own_snapshot(pk)
        with _NoChangeLog():
            snapshot = loader.commit_snapshot(snapshot)
            loader.queue_processing(snapshot)
        return Response(snapshot.status_payload(), status=status.HTTP_202_ACCEPTED)


class SnapshotStatusView(IngestBaseView):
    """GET: a snapshot's status, counts, warnings and errors. DELETE: abort an open snapshot."""

    def get(self, request, pk):
        return Response(self.own_snapshot(pk).status_payload())

    def delete(self, request, pk):
        snapshot = self.own_snapshot(pk)
        with _NoChangeLog():
            loader.abort_snapshot(snapshot)
        return Response(status=status.HTTP_204_NO_CONTENT)


class SchemaView(APIView):
    """The JSON Schema for the current schema_version (public: it contains no data)."""

    authentication_classes = []
    permission_classes = [AllowAny]

    def get(self, request):
        return Response(ENVELOPE_SCHEMA)

