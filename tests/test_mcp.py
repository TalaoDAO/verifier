import asyncio
import json

import anyio
from mcp import ClientSession
from mcp.shared.memory import create_client_server_memory_streams

from eudi_age_mcp.server import create_server
from test_age import AgeService, FakeOIDC, CONFIG


def test_real_sdk_initialization_tools_and_minimal_result():
    async def scenario():
        clock = [1800000000.0]
        service = AgeService(CONFIG, FakeOIDC(clock), lambda: clock[0])
        server = create_server(service)
        async with create_client_server_memory_streams() as (client_streams, server_streams):
            async with anyio.create_task_group() as group:
                group.start_soon(server.run, *server_streams, server.create_initialization_options())
                async with ClientSession(*client_streams) as client:
                    initialized = await client.initialize()
                    assert initialized.server_info.name == 'eudi-wallet-age'
                    tools = (await client.list_tools()).tools
                    assert [t.name for t in tools] == ['start_age_verification', 'get_verification_status']
                    assert tools[0].annotations.read_only_hint is False
                    started = await client.call_tool('start_age_verification', {})
                    assert not started.is_error
                    data = started.structured_content
                    row = service.rows[data['verification_id']]
                    service.authorize(row['view'], 'fixture-browser')
                    service.callback(row['oauth_state'], 'fixture-browser', 'fixture-code')
                    result = await client.call_tool('get_verification_status', {'verification_id': data['verification_id']})
                    assert result.structured_content['age_over_18'] is True
                    assert 'claims' not in json.dumps(result.structured_content)
                    rejected = await client.call_tool('get_verification_status', {'verification_id':'x'*43})
                    assert rejected.is_error and 'private' not in rejected.content[0].text.lower()
                group.cancel_scope.cancel()
    async def bounded():
        with anyio.fail_after(10):
            await scenario()
    asyncio.run(bounded())
