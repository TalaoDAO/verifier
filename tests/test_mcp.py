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


def test_stdio_legacy_handshake_from_independent_copy(tmp_path):
    """Real stdio process + loopback companion; no Hub request and no production key."""
    import select
    import shutil
    import socket
    import subprocess
    import sys
    from pathlib import Path
    from test_age import CONFIG
    root = Path(__file__).resolve().parents[1]
    isolated = tmp_path / 'standalone'
    shutil.copytree(root, isolated, ignore=shutil.ignore_patterns('__pycache__', '.pytest_cache', 'releases', '.venv'))
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    config = tmp_path / 'private.json'
    config.write_text(json.dumps({**CONFIG, 'redirect_uris': [f'http://127.0.0.1:{port}/callback']})); config.chmod(0o600)
    process = subprocess.Popen([sys.executable, str(isolated / 'server.py'), '--config', str(config)],
        cwd=tmp_path, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    def call(payload):
        process.stdin.write(json.dumps(payload) + '\n'); process.stdin.flush()
        assert select.select([process.stdout], [], [], 10)[0], 'MCP response deadline'
        return json.loads(process.stdout.readline())
    try:
        reply = call({'jsonrpc':'2.0', 'id':1, 'method':'initialize', 'params':{
            'protocolVersion':'2025-11-25', 'capabilities':{}, 'clientInfo':{'name':'isolated-fixture','version':'1'}}})
        assert reply['result']['protocolVersion'] == '2025-11-25'
        process.stdin.write(json.dumps({'jsonrpc':'2.0','method':'notifications/initialized'}) + '\n'); process.stdin.flush()
        tools = call({'jsonrpc':'2.0','id':2,'method':'tools/list','params':{}})['result']['tools']
        assert len(tools) == 2 and tools[0]['outputSchema']['additionalProperties'] is False
        denied = call({'jsonrpc':'2.0','id':3,'method':'tools/call','params':{
            'name':'get_verification_status','arguments':{'verification_id':'x'*43}}})
        assert denied['result']['isError'] is True
        assert 'access-fixture' not in json.dumps(denied)
    finally:
        process.stdin.close()
        try: process.wait(timeout=5)
        except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=5)
        assert 'access-fixture' not in process.stderr.read()
