"""Tests for _AuditObservedClient.send multipart/form-data normalization and file_upload archive handling.

These tests verify that:
1. files= kwarg is properly normalized to multipart/form-data Request (no TypeError)
2. Archive test files (zip_slip, zip_bomb) return proper (content, filename, content_type) tuples
3. Extra fields and headers are preserved in multipart requests
"""
import asyncio
import io
import zipfile

import pytest

from agenticscanner.scanners.web_audit import _AuditObservedClient, Request, Response
from agenticscanner.scanners.file_upload import FileUploadScanner


def _body_text(request) -> str:
    # Latin-1 is lossless for test inspection only; transport bytes stay unchanged.
    return request.body.decode("latin-1") if isinstance(request.body, bytes) else request.body


class MockInnerClient:
    """Mock inner client that captures the Request object sent to it."""
    def __init__(self):
        self.sent_requests = []
        self.reply = Response(status=200, text="OK", headers={"content-type": "text/html"}, url="https://example.com/upload")

    async def send(self, request, **kwargs):
        self.sent_requests.append(request)
        return self.reply


class FailingMockInnerClient:
    """Mock inner client that raises on send."""
    def __init__(self, error):
        self.error = error

    async def send(self, request, **kwargs):
        raise self.error


@pytest.fixture
def observed_client():
    inner = MockInnerClient()
    return _AuditObservedClient(inner), inner


class TestMultipartNormalization:
    """Tests for _AuditObservedClient.send multipart/form-data handling."""

    @pytest.mark.asyncio
    async def test_files_only_multipart_request(self, observed_client):
        """Test that files= alone creates proper multipart/form-data Request."""
        client, inner = observed_client
        
        files = {
            "upload": ("shell.php", b"<?php system($_GET['cmd']); ?>", "application/x-php")
        }
        
        await client.send(method="POST", url="https://example.com/upload", files=files)
        
        assert len(inner.sent_requests) == 1
        req = inner.sent_requests[0]
        assert req.method == "POST"
        assert req.url == "https://example.com/upload"
        assert req.content_type.startswith("multipart/form-data")
        assert "boundary=" in req.content_type
        assert req.headers["Content-Type"] == req.content_type
        assert req.body is not None
        # Verify multipart structure
        assert 'Content-Disposition: form-data; name="upload"; filename="shell.php"' in _body_text(req)
        assert "Content-Type: application/x-php" in _body_text(req)
        assert "<?php system($_GET['cmd']); ?>" in _body_text(req)
        assert _body_text(req).endswith(f'--{req.content_type.split("boundary=")[1]}--\r\n')

    @pytest.mark.asyncio
    async def test_files_with_extra_data_fields(self, observed_client):
        """Test that files= with data= preserves extra form fields."""
        client, inner = observed_client
        
        files = {
            "file": ("test.txt", b"file content", "text/plain")
        }
        data = {
            "username": "attacker",
            "action": "upload"
        }
        
        await client.send(method="POST", url="https://example.com/upload", files=files, data=data)
        
        assert len(inner.sent_requests) == 1
        req = inner.sent_requests[0]
        assert req.content_type.startswith("multipart/form-data")
        # Verify extra fields are included
        assert 'Content-Disposition: form-data; name="username"' in _body_text(req)
        assert "attacker" in _body_text(req)
        assert 'Content-Disposition: form-data; name="action"' in _body_text(req)
        assert "upload" in _body_text(req)
        # Verify file part still present
        assert 'filename="test.txt"' in _body_text(req)
        assert "file content" in _body_text(req)

    @pytest.mark.asyncio
    async def test_files_with_custom_headers_preserved(self, observed_client):
        """Test that custom headers are preserved in multipart request."""
        client, inner = observed_client
        
        files = {
            "file": ("test.txt", b"content", "text/plain")
        }
        headers = {
            "X-Custom-Header": "test-value",
            "Authorization": "Bearer token123"
        }
        
        await client.send(method="POST", url="https://example.com/upload", files=files, headers=headers)
        
        assert len(inner.sent_requests) == 1
        req = inner.sent_requests[0]
        assert req.headers.get("X-Custom-Header") == "test-value"
        assert req.headers.get("Authorization") == "Bearer token123"
        # Content-Type should be multipart with boundary (not overridden by custom header)
        assert req.content_type.startswith("multipart/form-data")
        assert "boundary=" in req.content_type

    @pytest.mark.asyncio
    async def test_files_with_two_tuple_format(self, observed_client):
        """Test files= with (filename, content) tuple defaults content-type."""
        client, inner = observed_client
        
        files = {
            "upload": ("shell.php", b"<?php echo 'test'; ?>")
        }
        
        await client.send(method="POST", url="https://example.com/upload", files=files)
        
        req = inner.sent_requests[0]
        assert req.content_type.startswith("multipart/form-data")
        assert 'filename="shell.php"' in _body_text(req)
        assert "Content-Type: application/octet-stream" in _body_text(req)

    @pytest.mark.asyncio
    async def test_files_with_raw_bytes_content(self, observed_client):
        """Test files= with raw bytes content (no tuple)."""
        client, inner = observed_client
        
        files = {
            "upload": b"raw bytes content"
        }
        
        await client.send(method="POST", url="https://example.com/upload", files=files)
        
        req = inner.sent_requests[0]
        assert req.content_type.startswith("multipart/form-data")
        assert 'name="upload"' in _body_text(req)
        assert "raw bytes content" in _body_text(req)

    @pytest.mark.asyncio
    async def test_binary_content_is_byte_preserved(self, observed_client):
        client, inner = observed_client
        binary = bytes(range(256))
        await client.send(
            method="POST", url="https://example.com/upload",
            files={"upload": ("raw.bin", binary, "application/octet-stream")},
        )
        req = inner.sent_requests[0]
        assert isinstance(req.body, bytes)
        assert binary in req.body

    @pytest.mark.asyncio
    async def test_multiple_files_in_single_request(self, observed_client):
        """Test multiple files in one multipart request."""
        client, inner = observed_client
        
        files = {
            "file1": ("a.txt", b"content1", "text/plain"),
            "file2": ("b.txt", b"content2", "text/plain")
        }
        
        await client.send(method="POST", url="https://example.com/upload", files=files)
        
        req = inner.sent_requests[0]
        assert req.content_type.startswith("multipart/form-data")
        assert 'filename="a.txt"' in _body_text(req)
        assert 'filename="b.txt"' in _body_text(req)
        assert "content1" in _body_text(req)
        assert "content2" in _body_text(req)

    @pytest.mark.asyncio
    async def test_transport_exception_accounted(self, observed_client):
        """Test that transport exceptions are accounted in _AuditObservedClient.errors."""
        inner = FailingMockInnerClient(ConnectionError("connection refused"))
        client = _AuditObservedClient(inner)
        
        files = {"upload": ("test.txt", b"content", "text/plain")}
        
        with pytest.raises(ConnectionError):
            await client.send(method="POST", url="https://example.com/upload", files=files)
        
        assert client.failures == 1
        assert len(client.errors) == 1
        assert client.errors[0]["reason"] == "transport_exception"
        assert client.errors[0]["error_type"] == "ConnectionError"

    @pytest.mark.asyncio
    async def test_http_blocked_status_accounted(self, observed_client):
        """Test that 401/403/429 responses are accounted as http_blocked."""
        client, inner = observed_client
        inner.reply = Response(status=403, text="Forbidden", headers={}, url="https://example.com/upload")
        
        files = {"upload": ("test.txt", b"content", "text/plain")}
        
        resp = await client.send(method="POST", url="https://example.com/upload", files=files)
        
        assert resp.status == 403
        assert client.failures == 1
        assert client.errors[0]["reason"] == "http_blocked_403"


class TestFileUploadArchiveTuples:
    """Tests for file_upload.py archive test file tuple format."""

    def test_zip_slip_returns_proper_tuple(self):
        """Test that zip_slip returns (bytes, filename, content_type) tuple."""
        scanner = FileUploadScanner(client=None)
        zip_slip = scanner.test_files["zip_slip"]
        
        assert isinstance(zip_slip, tuple), f"Expected tuple, got {type(zip_slip)}"
        assert len(zip_slip) == 3, f"Expected 3 elements, got {len(zip_slip)}"
        content, filename, content_type = zip_slip
        assert isinstance(content, bytes), "Content should be bytes"
        assert filename == "exploit.zip", f"Expected exploit.zip, got {filename}"
        assert content_type == "application/zip", f"Expected application/zip, got {content_type}"
        # Verify it's a valid zip with path traversal entries
        with zipfile.ZipFile(io.BytesIO(content), 'r') as zf:
            names = zf.namelist()
            assert any("../" in n or "..\\" in n for n in names), "Zip should contain path traversal paths"

    def test_zip_bomb_returns_proper_tuple(self):
        """Test that zip_bomb returns (bytes, filename, content_type) tuple."""
        scanner = FileUploadScanner(client=None)
        zip_bomb = scanner.test_files["zip_bomb"]
        
        assert isinstance(zip_bomb, tuple), f"Expected tuple, got {type(zip_bomb)}"
        assert len(zip_bomb) == 3, f"Expected 3 elements, got {len(zip_bomb)}"
        content, filename, content_type = zip_bomb
        assert isinstance(content, bytes), "Content should be bytes"
        assert filename == "bomb.zip", f"Expected bomb.zip, got {filename}"
        assert content_type == "application/zip", f"Expected application/zip, got {content_type}"
        # Verify it's a valid zip with multiple files
        with zipfile.ZipFile(io.BytesIO(content), 'r') as zf:
            names = zf.namelist()
            assert len(names) == 10, f"Expected 10 files in zip bomb, got {len(names)}"
            for name in names:
                assert name.startswith("file_") and name.endswith(".txt")

    def test_zip_slip_content_unpackable(self):
        """Test that zip_slip tuple can be unpacked without 'too many values' error."""
        scanner = FileUploadScanner(client=None)
        # This should not raise "too many values to unpack (expected 3)"
        content, filename, ctype = scanner.test_files["zip_slip"]
        assert content
        assert filename
        assert ctype

    def test_zip_bomb_content_unpackable(self):
        """Test that zip_bomb tuple can be unpacked without 'too many values' error."""
        scanner = FileUploadScanner(client=None)
        # This should not raise "too many values to unpack (expected 3)"
        content, filename, ctype = scanner.test_files["zip_bomb"]
        assert content
        assert filename
        assert ctype


class TestFileUploadScannerIntegration:
    """Integration tests for FileUploadScanner using mocked transport."""

    @pytest.mark.asyncio
    async def test_upload_file_no_typeerror_on_files_kwarg(self):
        """Test that _upload_file doesn't raise TypeError on files= kwarg."""
        inner = MockInnerClient()
        inner.reply = Response(status=200, text="uploaded successfully", headers={}, url="https://example.com/upload")
        observed = _AuditObservedClient(inner)
        
        scanner = FileUploadScanner(client=observed)
        
        # This used to raise TypeError: HttpClient.send() got unexpected keyword argument 'files'
        result = await scanner._upload_file(
            url="https://example.com/upload",
            param="file",
            file_content=b"<?php system($_GET['cmd']); ?>",
            filename="shell.php",
            content_type="application/x-php"
        )
        
        assert result["status"] == 200
        assert "uploaded" in result["text"].lower()
        assert len(inner.sent_requests) == 1
        req = inner.sent_requests[0]
        assert req.method == "POST"
        assert req.content_type.startswith("multipart/form-data")
        assert 'filename="shell.php"' in _body_text(req)

    @pytest.mark.asyncio
    async def test_scan_zip_slip_no_unpack_error(self):
        """Test that scan_zip_slip works without tuple unpack error."""
        inner = MockInnerClient()
        inner.reply = Response(status=200, text="uploaded and extracted", headers={}, url="https://example.com/upload")
        observed = _AuditObservedClient(inner)
        
        scanner = FileUploadScanner(client=observed)
        
        findings = await scanner.scan_zip_slip("https://example.com/upload", "file")
        
        # Should not raise "too many values to unpack (expected 3)"
        assert isinstance(findings, list)
        assert len(inner.sent_requests) == 1
        req = inner.sent_requests[0]
        assert req.content_type.startswith("multipart/form-data")
        assert 'filename="exploit.zip"' in _body_text(req)

    @pytest.mark.asyncio
    async def test_scan_zip_bomb_no_unpack_error(self):
        """Test that scan_zip_bomb works without tuple unpack error."""
        inner = MockInnerClient()
        inner.reply = Response(status=200, text="uploaded", headers={}, url="https://example.com/upload")
        observed = _AuditObservedClient(inner)
        
        scanner = FileUploadScanner(client=observed)
        
        findings = await scanner.scan_zip_bomb("https://example.com/upload", "file")
        
        # Should not raise "too many values to unpack (expected 3)"
        assert isinstance(findings, list)
        assert len(inner.sent_requests) == 1
        req = inner.sent_requests[0]
        assert req.content_type.startswith("multipart/form-data")
        assert 'filename="bomb.zip"' in _body_text(req)
