from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING
from unittest.mock import ANY, AsyncMock, call

import pytest
from homeconnect_websocket import (
    AllreadyConnectedError,
    AuthenticationError,
    ConnectionFailedError,
    ConnectionState,
    HCSession,
    HCSessionReconnect,
)
from homeconnect_websocket.message import Action, Message
from homeconnect_websocket.testutils import TEST_APP_ID, TEST_APP_NAME

from const import (
    CLIENT_MESSAGE_ID,
    DEVICE_MESSAGE_SET_1,
    DEVICE_MESSAGE_SET_2,
    DEVICE_MESSAGE_SET_3,
    SERVER_MESSAGE_ID,
    SESSION_ID,
)

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from tests.utils import ApplianceServerAes

    from utils import ApplianceServer


@pytest.mark.asyncio
async def test_session_connect_tls(
    appliance_server_tls: Callable[..., Awaitable[ApplianceServer]],
) -> None:
    """Test Session connection."""
    appliance_server = await appliance_server_tls(DEVICE_MESSAGE_SET_1)
    connection_callback = AsyncMock()
    message_handler = AsyncMock()

    session = HCSession(
        appliance_server.host,
        app_name=TEST_APP_NAME,
        app_id=TEST_APP_ID,
        psk64=appliance_server.psk64,
        message_handler=message_handler,
        handshake=False,
        connection_state_callback=connection_callback,
    )

    assert not session.connected
    assert session.connection_state == ConnectionState.CLOSED
    await session.connect()
    assert session.connected
    assert session.connection_state == ConnectionState.CONNECTED

    await session.close()
    assert not session.connected
    assert session.connection_state == ConnectionState.CLOSED

    connection_callback.assert_has_awaits(
        [
            call(ConnectionState.CONNECTING),
            call(ConnectionState.CONNECTED),
            call(ConnectionState.CLOSING),
            call(ConnectionState.CLOSED),
        ]
    )
    message_handler.assert_called_once_with(
        Message(
            sid=SESSION_ID,
            msg_id=SERVER_MESSAGE_ID,
            resource="/ei/initialValues",
            version=2,
            action=Action.POST,
            data=[{"edMsgID": CLIENT_MESSAGE_ID}],
            code=None,
        )
    )


@pytest.mark.asyncio
async def test_session_connect_aes(
    appliance_server_aes: Callable[..., Awaitable[ApplianceServerAes]],
) -> None:
    """Test Session connection failing."""
    appliance_server = await appliance_server_aes(DEVICE_MESSAGE_SET_1)
    connection_callback = AsyncMock()
    message_handler = AsyncMock()

    session = HCSession(
        appliance_server.host,
        app_name=TEST_APP_NAME,
        app_id=TEST_APP_ID,
        psk64=appliance_server.psk64,
        iv64=appliance_server.iv64,
        message_handler=message_handler,
        handshake=False,
        connection_state_callback=connection_callback,
    )

    assert not session.connected
    assert session.connection_state == ConnectionState.CLOSED
    await session.connect()
    assert session.connected
    assert session.connection_state == ConnectionState.CONNECTED

    await session.close()
    assert not session.connected
    assert session.connection_state == ConnectionState.CLOSED

    connection_callback.assert_has_awaits(
        [
            call(ConnectionState.CONNECTING),
            call(ConnectionState.CONNECTED),
            call(ConnectionState.CLOSING),
            call(ConnectionState.CLOSED),
        ]
    )
    message_handler.assert_called_once_with(
        Message(
            sid=SESSION_ID,
            msg_id=SERVER_MESSAGE_ID,
            resource="/ei/initialValues",
            version=2,
            action=Action.POST,
            data=[{"edMsgID": CLIENT_MESSAGE_ID}],
            code=None,
        )
    )


@pytest.mark.asyncio
async def test_session_handshake_1(
    appliance_server: Callable[..., Awaitable[ApplianceServer]],
) -> None:
    """Test Session Handshake with Message set 1."""
    appliance = await appliance_server(DEVICE_MESSAGE_SET_1)
    connection_callback = AsyncMock()
    session = HCSession(
        appliance.host,
        app_name=TEST_APP_NAME,
        app_id=TEST_APP_ID,
        psk64=None,
        connection_state_callback=connection_callback,
    )

    await session.connect()
    await session.close()

    connection_callback.assert_has_awaits(
        [
            call(ConnectionState.CONNECTING),
            call(ConnectionState.HANDSHAKE),
            call(ConnectionState.CONNECTED),
            call(ConnectionState.CLOSING),
            call(ConnectionState.CLOSED),
        ]
    )

    assert appliance.messages[0] == Message(
        sid=10,
        msg_id=20,
        resource="/ei/initialValues",
        version=2,
        action=Action.RESPONSE,
        data=[
            {
                "deviceType": "Application",
                "deviceName": "Test Device",
                "deviceID": "c6683b15",
            }
        ],
    )
    assert list(appliance.messages[0].data[0].items()) == list(
        {
            "deviceType": "Application",
            "deviceName": "Test Device",
            "deviceID": "c6683b15",
        }.items()
    )

    assert appliance.messages[1] == Message(
        sid=10, msg_id=30, resource="/ci/services", version=1, action=Action.GET
    )

    assert appliance.messages[2] == Message(
        sid=10, msg_id=31, resource="/iz/info", version=1, action=Action.GET
    )

    assert appliance.messages[3] == Message(
        sid=10, msg_id=32, resource="/ei/deviceReady", version=2, action=Action.NOTIFY
    )

    assert appliance.messages[4] == Message(
        sid=10, msg_id=33, resource="/ni/info", version=1, action=Action.GET
    )


@pytest.mark.asyncio
async def test_session_handshake_2(
    appliance_server: Callable[..., Awaitable[ApplianceServer]],
) -> None:
    """Test Session Handshake with Message set 2."""
    appliance = await appliance_server(DEVICE_MESSAGE_SET_2)
    connection_callback = AsyncMock()

    session = HCSession(
        appliance.host,
        app_name=TEST_APP_NAME,
        app_id=TEST_APP_ID,
        psk64=None,
        connection_state_callback=connection_callback,
    )

    await session.connect()
    await session.close()

    connection_callback.assert_has_awaits(
        [
            call(ConnectionState.CONNECTING),
            call(ConnectionState.HANDSHAKE),
            call(ConnectionState.CONNECTED),
            call(ConnectionState.CLOSING),
            call(ConnectionState.CLOSED),
        ]
    )

    assert appliance.messages[0] == Message(
        sid=10,
        msg_id=20,
        resource="/ei/initialValues",
        version=1,
        action=Action.RESPONSE,
        data=[
            {
                "deviceType": 2,
                "deviceName": "Test Device",
                "deviceID": "c6683b15",
            }
        ],
    )
    assert list(appliance.messages[0].data[0].items()) == list(
        {
            "deviceType": 2,
            "deviceName": "Test Device",
            "deviceID": "c6683b15",
        }.items()
    )

    assert appliance.messages[1] == Message(
        sid=10, msg_id=30, resource="/ci/services", version=1, action=Action.GET
    )

    assert appliance.messages[2] == Message(
        sid=10,
        msg_id=31,
        resource="/ci/authentication",
        version=1,
        action=Action.GET,
        data=[{"nonce": ANY}],
    )

    assert appliance.messages[3] == Message(
        sid=10, msg_id=32, resource="/ci/info", version=1, action=Action.GET
    )


@pytest.mark.asyncio
async def test_session_handshake_3(
    appliance_server: Callable[..., Awaitable[ApplianceServer]],
) -> None:
    """Test Session Handshake with Message set 2."""
    appliance = await appliance_server(DEVICE_MESSAGE_SET_3)
    connection_callback = AsyncMock()

    session = HCSession(
        appliance.host,
        app_name=TEST_APP_NAME,
        app_id=TEST_APP_ID,
        psk64=None,
        connection_state_callback=connection_callback,
    )

    await session.connect()
    await session.close()

    connection_callback.assert_has_awaits(
        [
            call(ConnectionState.CONNECTING),
            call(ConnectionState.HANDSHAKE),
            call(ConnectionState.CONNECTED),
            call(ConnectionState.CLOSING),
            call(ConnectionState.CLOSED),
        ]
    )

    assert appliance.messages[0] == Message(
        sid=10,
        msg_id=20,
        resource="/ei/initialValues",
        version=2,
        action=Action.RESPONSE,
        data=[
            {
                "deviceType": "Application",
                "deviceName": "Test Device",
                "deviceID": "c6683b15",
            }
        ],
    )
    assert list(appliance.messages[0].data[0].items()) == list(
        {
            "deviceType": "Application",
            "deviceName": "Test Device",
            "deviceID": "c6683b15",
        }.items()
    )

    assert appliance.messages[1] == Message(
        sid=10, msg_id=30, resource="/ci/services", version=1, action=Action.GET
    )

    assert appliance.messages[2] == Message(
        sid=10,
        msg_id=31,
        resource="/ci/authentication",
        version=2,
        action=Action.GET,
        data=[{"nonce": ANY}],
    )

    assert appliance.messages[3] == Message(
        sid=10, msg_id=32, resource="/ci/info", version=2, action=Action.GET
    )

    assert appliance.messages[4] == Message(
        sid=10, msg_id=33, resource="/ei/deviceReady", version=2, action=Action.NOTIFY
    )

    assert appliance.messages[5] == Message(
        sid=10, msg_id=34, resource="/ni/info", version=1, action=Action.GET
    )


@pytest.mark.asyncio
async def test_session_connect_failed() -> None:
    """Test Session connction failing."""
    connection_callback = AsyncMock()

    session = HCSession(
        "127.0.0.1",
        app_name=TEST_APP_NAME,
        app_id=TEST_APP_ID,
        psk64=None,
        connection_state_callback=connection_callback,
    )

    with pytest.raises(ConnectionFailedError):
        await session.connect()

    assert not session.connected
    assert session.connection_state == ConnectionState.ABNORMAL_CLOSURE

    await session.close()

    connection_callback.assert_has_awaits(
        [
            call(ConnectionState.CONNECTING),
            call(ConnectionState.ABNORMAL_CLOSURE),
        ]
    )


@pytest.mark.asyncio
async def test_session_auth_error_tls(
    appliance_server_tls: Callable[..., Awaitable[ApplianceServer]],
) -> None:
    """Test Session connction failing."""
    appliance_server = await appliance_server_tls(DEVICE_MESSAGE_SET_1)
    connection_callback = AsyncMock()

    session = HCSession(
        appliance_server.host,
        app_name=TEST_APP_NAME,
        app_id=TEST_APP_ID,
        psk64="DucPCx_bN2d0fP07ptJDas_umP6YK63aAsrgl7kUWZk",
        connection_state_callback=connection_callback,
    )

    with pytest.raises(AuthenticationError):
        await session.connect()

    await session.close()

    connection_callback.assert_has_awaits(
        [
            call(ConnectionState.CONNECTING),
            call(ConnectionState.AUTHENTICATION_ERROR),
        ]
    )


@pytest.mark.asyncio
async def test_session_auth_error_aes(
    appliance_server_aes: Callable[..., Awaitable[ApplianceServerAes]],
) -> None:
    """Test Session connction failing."""
    appliance_server = await appliance_server_aes(DEVICE_MESSAGE_SET_1)
    connection_callback = AsyncMock()

    session = HCSession(
        appliance_server.host,
        app_name=TEST_APP_NAME,
        app_id=TEST_APP_ID,
        psk64="DucPCx_bN2d0fP07ptJDas_umP6YK63aAsrgl7kUWZk",
        iv64="8sJeiM2Hofw3XA7M1WB91E==",
        connection_state_callback=connection_callback,
    )

    with pytest.raises(AuthenticationError):
        await session.connect()

    await session.close()

    connection_callback.assert_has_awaits(
        [
            call(ConnectionState.CONNECTING),
            call(ConnectionState.AUTHENTICATION_ERROR),
        ]
    )


@pytest.mark.asyncio
async def test_session_allready_connected(
    appliance_server: Callable[..., Awaitable[ApplianceServer]],
) -> None:
    """Test Session connction failing."""
    appliance = await appliance_server(DEVICE_MESSAGE_SET_3)
    connection_callback = AsyncMock()

    session = HCSession(
        appliance.host,
        app_name=TEST_APP_NAME,
        app_id=TEST_APP_ID,
        psk64=None,
        handshake=False,
        connection_state_callback=connection_callback,
    )

    await session.connect()
    assert session.connected
    assert session.connection_state == ConnectionState.CONNECTED

    with pytest.raises(AllreadyConnectedError):
        await session.connect()

    await session.close()

    connection_callback.assert_has_awaits(
        [
            call(ConnectionState.CONNECTING),
            call(ConnectionState.CONNECTED),
            call(ConnectionState.CLOSING),
            call(ConnectionState.CLOSED),
        ]
    )


@pytest.mark.asyncio
async def test_session_connection_closed(
    appliance_server: Callable[..., Awaitable[ApplianceServer]],
) -> None:
    """Test Session connection."""
    appliance = await appliance_server(DEVICE_MESSAGE_SET_3)
    connection_callback = AsyncMock()

    session = HCSession(
        appliance.host,
        app_name=TEST_APP_NAME,
        app_id=TEST_APP_ID,
        psk64=None,
        handshake=False,
        connection_state_callback=connection_callback,
    )

    assert not session.connected
    assert session.connection_state == ConnectionState.CLOSED

    await session.connect()

    assert session.connected
    assert session.connection_state == ConnectionState.CONNECTED

    await appliance.ws.close()

    await asyncio.sleep(1)

    assert not session.connected
    assert session.connection_state == ConnectionState.ABNORMAL_CLOSURE

    connection_callback.assert_has_awaits(
        [
            call(ConnectionState.CONNECTING),
            call(ConnectionState.CONNECTED),
            call(ConnectionState.ABNORMAL_CLOSURE),
        ]
    )

    await session.close()


@pytest.mark.asyncio
async def test_session_reconnect_manual(
    appliance_server: Callable[..., Awaitable[ApplianceServer]],
) -> None:
    """Test Session connection."""
    appliance = await appliance_server(DEVICE_MESSAGE_SET_1)
    connection_callback = AsyncMock()

    session = HCSession(
        appliance.host,
        app_name=TEST_APP_NAME,
        app_id=TEST_APP_ID,
        psk64=None,
        handshake=False,
        connection_state_callback=connection_callback,
    )

    assert not session.connected
    assert session.connection_state == ConnectionState.CLOSED
    await session.connect()
    assert session.connected
    assert session.connection_state == ConnectionState.CONNECTED

    await appliance.ws.close()

    await asyncio.sleep(1)

    assert not session.connected
    assert session.connection_state == ConnectionState.ABNORMAL_CLOSURE

    await session.connect()

    await session.close()

    connection_callback.assert_has_awaits(
        [
            call(ConnectionState.CONNECTING),
            call(ConnectionState.CONNECTED),
            call(ConnectionState.ABNORMAL_CLOSURE),
            call(ConnectionState.CONNECTING),
            call(ConnectionState.CONNECTED),
            call(ConnectionState.CLOSING),
            call(ConnectionState.CLOSED),
        ]
    )


@pytest.mark.asyncio
async def test_session_reconnect_auto(
    appliance_server: Callable[..., Awaitable[ApplianceServer]],
) -> None:
    """Test Session connection."""
    appliance = await appliance_server(DEVICE_MESSAGE_SET_1)
    connection_callback = AsyncMock()

    session = HCSessionReconnect(
        appliance.host,
        app_name=TEST_APP_NAME,
        app_id=TEST_APP_ID,
        psk64=None,
        handshake=False,
        connection_state_callback=connection_callback,
    )

    assert not session.connected
    assert session.connection_state == ConnectionState.CLOSED

    await session.connect()

    assert session.connected
    assert session.connection_state == ConnectionState.CONNECTED

    await appliance.ws.close()

    await asyncio.sleep(0)

    assert not session.connected
    assert session.connection_state == ConnectionState.RECONNECTING

    await asyncio.sleep(1)

    assert session.connected
    assert session.connection_state == ConnectionState.CONNECTED

    await session.close()

    connection_callback.assert_has_awaits(
        [
            call(ConnectionState.CONNECTING),
            call(ConnectionState.CONNECTED),
            call(ConnectionState.RECONNECTING),
            call(ConnectionState.CONNECTED),
            call(ConnectionState.CLOSING),
            call(ConnectionState.CLOSED),
        ]
    )


@pytest.mark.asyncio
async def test_session_reconnect_auto_handshake(
    appliance_server: Callable[..., Awaitable[ApplianceServer]],
) -> None:
    """Test Session connection."""
    appliance = await appliance_server(DEVICE_MESSAGE_SET_1)
    connection_callback = AsyncMock()

    session = HCSessionReconnect(
        appliance.host,
        app_name=TEST_APP_NAME,
        app_id=TEST_APP_ID,
        psk64=None,
        handshake=True,
        connection_state_callback=connection_callback,
    )

    assert not session.connected
    assert session.connection_state == ConnectionState.CLOSED

    await session.connect()

    assert session.connected
    assert session.connection_state == ConnectionState.CONNECTED

    await appliance.ws.close()

    await asyncio.sleep(0)

    assert not session.connected
    assert session.connection_state == ConnectionState.RECONNECTING

    await asyncio.sleep(1)

    assert session.connected
    assert session.connection_state == ConnectionState.CONNECTED

    await session.close()

    connection_callback.assert_has_awaits(
        [
            call(ConnectionState.CONNECTING),
            call(ConnectionState.HANDSHAKE),
            call(ConnectionState.CONNECTED),
            call(ConnectionState.RECONNECTING),
            call(ConnectionState.HANDSHAKE),
            call(ConnectionState.CONNECTED),
            call(ConnectionState.CLOSING),
            call(ConnectionState.CLOSED),
        ]
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("disconnect", [False, True], ids=["timeout", "disconnect"])
async def test_reconnect_handshake_retry(
    appliance_server: Callable[..., Awaitable[ApplianceServer]],
    monkeypatch: pytest.MonkeyPatch,
    *,
    disconnect: bool,
) -> None:
    """Retry a failed handshake with one reconnect loop and no stale reader."""
    appliance = await appliance_server(DEVICE_MESSAGE_SET_1)
    session = HCSessionReconnect(appliance.host, TEST_APP_NAME, TEST_APP_ID, None)
    await session.connect()

    monkeypatch.setattr("homeconnect_websocket.session.INITIAL_RECONNECT_DELAY", 0.05)
    reconnect = AsyncMock(wraps=session._reconnect_loop)
    monkeypatch.setattr(session, "_reconnect_loop", reconnect)
    handshake = session._handshake
    recovered = asyncio.Event()
    attempts = 0

    async def fail_once(init: Message) -> None:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            if disconnect:
                await appliance.ws.close()
            raise TimeoutError
        await handshake(init)
        recovered.set()

    monkeypatch.setattr(session, "_handshake", fail_once)
    try:
        await appliance.ws.close()
        async with asyncio.timeout(2):
            await recovered.wait()
        assert session.connected
        reconnect.assert_awaited_once()
    finally:
        await session.close()


@pytest.mark.asyncio
async def test_close_during_reconnect_backoff(
    appliance_server: Callable[..., Awaitable[ApplianceServer]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Closing during backoff must not close an already released client session."""
    appliance = await appliance_server(DEVICE_MESSAGE_SET_1)
    session = HCSessionReconnect(appliance.host, TEST_APP_NAME, TEST_APP_ID, None)
    await session.connect()

    retired = asyncio.Event()
    close = session._socket.close

    async def close_socket() -> None:
        await close()
        retired.set()

    monkeypatch.setattr(session._socket, "close", close_socket)
    monkeypatch.setattr(session, "_handshake", AsyncMock(side_effect=TimeoutError))
    await appliance.ws.close()
    async with asyncio.timeout(2):
        await retired.wait()
    await session.close()
    assert session.connection_state == ConnectionState.CLOSED
