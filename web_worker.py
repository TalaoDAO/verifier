"""Private hosted adapter: the website is the MCP client; GPT only sees two tools."""
import argparse
import asyncio
import json
import sys

import mcp.types as types
from mcp.server import Server
from mcp.server.stdio import stdio_server

from eudi_age_mcp.hosted import HostedStore, load_web


def create_server(store):
    names = ('start_age_verification', 'get_verification_status', 'authorize_browser', 'complete_browser', 'reset_browser')
    async def listed(context, params):
        return types.ListToolsResult(tools=[types.Tool(name=name, description='Private website adapter: '+name,
            inputSchema={'type':'object','properties':{'owner':{'type':'string'},'arguments':{'type':'object'}},
                'required':['owner','arguments'],'additionalProperties':False}) for name in names])
    async def called(context, params):
        try:
            data = params.arguments
            if params.name not in names or not isinstance(data,dict) or set(data) != {'owner','arguments'} or not isinstance(data['arguments'],dict):
                raise ValueError()
            result = store.run(data['owner'],params.name,data['arguments'])
            return types.CallToolResult(content=[types.TextContent(text=json.dumps(result))],structuredContent=result)
        except Exception:
            return types.CallToolResult(isError=True,content=[types.TextContent(text='Verification unavailable or expired')])
    return Server('eudi-wallet-age-web',version='0.1.1',on_list_tools=listed,on_call_tool=called)


async def serve(server):
    async with stdio_server() as (read,write):
        await server.run(read,write,server.create_initialization_options())


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', required=True)
    parser.add_argument('--state-dir', required=True)
    options = parser.parse_args()
    try:
        asyncio.run(serve(create_server(HostedStore(load_web(options.config),options.state_dir))))
    except Exception:
        print('Hosted age connector unavailable. Check its private configuration.',file=sys.stderr)
        raise SystemExit(1) from None
