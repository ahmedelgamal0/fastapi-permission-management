import fastapi_permission_management


def test_version_is_exposed() -> None:
    assert isinstance(fastapi_permission_management.__version__, str)
