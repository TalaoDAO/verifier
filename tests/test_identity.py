import json
import time

import pytest
from eudi_age_mcp.config import load
from eudi_age_mcp.oidc import ServiceError, identity_attributes
from eudi_age_mcp.service import AgeService
from eudi_age_mcp.server import tools_for, start_operation
from eudi_age_mcp.web import create_app
from test_age import CONFIG, BASE, FakeOIDC, rp

PID = CONFIG | {'verification_purpose':'pid', 'scope':'openid profile'}
PERSON = {'given_name':'Alice', 'family_name':'Example', 'birthdate':'1990-01-02',
          'place_of_birth':{'country':'FR','locality':'Paris','region':''},
          'portrait':'_9j_2Q', 'sub':'never-to-agent', 'email':'never@example.org'}


def test_identity_oidc_userinfo_projection_and_pkce(rp):
    client,row,metadata,claims,user,calls = rp
    client.config = PID
    row['attributes'] = ['given_name','family_name','birthdate','place_of_birth','portrait']
    claims.pop('age_over_18')
    user.clear(); user.update(PERSON | {'sub':claims['sub']})
    assert 'scope=openid+profile' in client.authorize(row)
    assert client.complete(row,'fixture-code') == claims['exp']
    assert set(row['identity']) == set(row['attributes'])
    assert row['identity']['portrait'] == PERSON['portrait']
    user['sub'] = 'another-person'
    with pytest.raises(ServiceError): client.complete(row,'fixture-code')


def test_identity_approval_subset_callback_expiry_and_no_tokens(tmp_path):
    config = tmp_path/'identity.json'; config.write_text(json.dumps(PID)); config.chmod(0o600)
    assert load(config)['verification_purpose'] == 'pid'
    now = [time.time()]
    class IdentityOIDC(FakeOIDC):
        def complete(self,row,code):
            row['identity'] = {k:v for k,v in identity_attributes(PERSON).items() if k in row['attributes']}
            return super().complete(row,code)
    service = AgeService(PID,IdentityOIDC(now),lambda:now[0])
    with pytest.raises(ServiceError): service.start()
    with pytest.raises(ServiceError): start_operation(service,'start_age_verification',{})
    with pytest.raises(ServiceError): service.start(['email'])
    started = start_operation(service,'start_identity_verification',{'attributes':['given_name','portrait']})
    row = service.rows[started['verification_id']]
    page = create_app(service).test_client().get('/v/'+row['view'],base_url=BASE)
    assert page.status_code == 200 and 'Portrait (si fourni)' in page.text
    assert 'Date de naissance</li>' not in page.text and PERSON['given_name'] not in page.text
    service.authorize(row['view'],'browser')
    service.callback(row['oauth_state'],'browser','fixture-code')
    result=service.status(started['verification_id'])
    assert result['identity_verified'] is True and 'age_over_18' not in result
    assert result['identity'] == {'given_name':'Alice','portrait':PERSON['portrait']}
    now[0]+=61
    assert service.status(started['verification_id'])['status']=='expired'
    assert 'identity' not in row
    tools=tools_for(PID)
    assert [t.name for t in tools]==['start_identity_verification','get_verification_status']
    assert 'identity' in tools[1].output_schema['properties']


@pytest.mark.parametrize('change',[{'birthdate':'1990-02-31'}, {'given_name':42},
    {'place_of_birth':{}}, {'portrait':'https://example.org/photo'}, {'portrait':'bad!'},
    {'portrait':'A'*470000}])
def test_identity_rejects_malformed_attributes(change):
    with pytest.raises(ServiceError): identity_attributes(PERSON | change)


def test_portrait_optional_and_legacy_birthplace_preserved():
    person=PERSON.copy(); person.pop('portrait'); person.pop('place_of_birth')
    person['pid_claims']={'birth_place':'Paris (France)', 'unrequested':'discard'}
    assert identity_attributes(person)['place_of_birth']=='Paris (France)'
    assert 'portrait' not in identity_attributes(person)


def test_remote_identity_scope_and_caller_isolation(tmp_path):
    from eudi_age_mcp.remote import RemoteStore
    from mcp.server.auth.provider import AccessToken
    store=RemoteStore(PID | {'web_origin':'https://mcp.example'},tmp_path/'state')
    def access(scope,subject='alice'):
        return AccessToken(token='fixture',client_id='fixture',subject=subject,scopes=[scope])
    with pytest.raises(ServiceError): store.owner(access('age:verify'))
    owner=store.owner(access('identity:verify'))
    other=store.owner(access('identity:verify','bob'))
    started=store.operate(owner,lambda s:s.start(['portrait']))
    with pytest.raises(ServiceError): store.operate(other,lambda s:s.status(started['verification_id']))


def test_identity_real_mcp_sdk_contract():
    import asyncio
    import anyio
    from mcp import ClientSession
    from mcp.shared.memory import create_client_server_memory_streams
    from eudi_age_mcp.server import create_server
    async def scenario():
        now=[time.time()]
        class IdentityOIDC(FakeOIDC):
            def complete(self,row,code):
                row['identity']={'given_name':'Alice','portrait':PERSON['portrait']}
                return super().complete(row,code)
        service=AgeService(PID,IdentityOIDC(now),lambda:now[0])
        server=create_server(service)
        with anyio.fail_after(10):
            async with create_client_server_memory_streams() as (cs,ss):
                async with anyio.create_task_group() as group:
                    group.start_soon(server.run,*ss,server.create_initialization_options())
                    async with ClientSession(*cs) as client:
                        await client.initialize()
                        tools=(await client.list_tools()).tools
                        assert tools[0].name=='start_identity_verification'
                        rejected=await client.call_tool('start_identity_verification',{})
                        assert rejected.is_error
                        started=await client.call_tool('start_identity_verification',{'attributes':['given_name','portrait']})
                        assert not started.is_error
                        handle=started.structured_content['verification_id']
                        row=service.rows[handle]
                        service.authorize(row['view'],'browser')
                        service.callback(row['oauth_state'],'browser','fixture-code')
                        result=await client.call_tool('get_verification_status',{'verification_id':handle})
                        assert not result.is_error
                        assert result.structured_content['identity']['portrait']==PERSON['portrait']
                        assert 'age_over_18' not in result.structured_content
                    group.cancel_scope.cancel()
    asyncio.run(scenario())
