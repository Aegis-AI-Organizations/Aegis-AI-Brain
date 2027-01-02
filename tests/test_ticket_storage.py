from unittest.mock import MagicMock, patch

from minio.error import S3Error

from services.ticket_storage import TicketStorageClient


def _s3_error():
    return S3Error(
        code="NoSuchKey",
        message="Object does not exist",
        resource="/bucket/object",
        request_id="req-1",
        host_id="host-1",
        response=MagicMock(),
    )


@patch("services.ticket_storage.Minio")
def test_object_exists_returns_true_when_stat_object_succeeds(mock_minio_class):
    mock_client = MagicMock()
    mock_minio_class.return_value = mock_client

    storage = TicketStorageClient()

    assert storage.object_exists("attachments/some-object.png") is True
    mock_client.stat_object.assert_called_once_with(
        storage.bucket, "attachments/some-object.png"
    )


@patch("services.ticket_storage.Minio")
def test_object_exists_returns_false_when_s3_error_raised(mock_minio_class):
    mock_client = MagicMock()
    mock_client.stat_object.side_effect = _s3_error()
    mock_minio_class.return_value = mock_client

    storage = TicketStorageClient()

    assert storage.object_exists("attachments/missing.png") is False


@patch("services.ticket_storage.Minio")
def test_object_exists_does_not_swallow_other_errors(mock_minio_class):
    mock_client = MagicMock()
    mock_client.stat_object.side_effect = ConnectionError("minio unreachable")
    mock_minio_class.return_value = mock_client

    storage = TicketStorageClient()

    try:
        storage.object_exists("attachments/some-object.png")
    except ConnectionError:
        pass
    else:
        raise AssertionError("expected ConnectionError to propagate")
