"""Remote service launcher. TLS terminates at a trusted local reverse proxy."""
import argparse
import logging
import uvicorn
from eudi_age_mcp.remote import create_app, load_remote

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Authenticated remote MCP age or identity verification')
    parser.add_argument('--config', required=True)
    parser.add_argument('--port', type=int, default=5090)
    args = parser.parse_args()
    try:
        config = load_remote(args.config)
        app = create_app(config)
    except Exception:
        raise SystemExit('Remote MCP unavailable: check private configuration and state permissions.') from None
    # Access/error URLs can contain browser capabilities and OIDC codes.
    logging.disable(logging.CRITICAL)
    uvicorn.run(app, host='127.0.0.1', port=args.port, access_log=False,
                log_config=None, proxy_headers=False)
