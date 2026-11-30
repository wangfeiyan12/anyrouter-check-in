import hashlib
import re
from unittest.mock import MagicMock

from checkin import execute_check_in, get_user_info, refresh_access_token
from utils.config import ProviderConfig


def anyrouter_config():
	return ProviderConfig(name='anyrouter', domain='https://anyrouter.top')


def test_refresh_access_token_uses_anyrouter_refresh_endpoint():
	client = MagicMock()
	client.post.return_value.status_code = 200
	client.post.return_value.json.return_value = {'success': True, 'data': {'accessToken': 'access-token'}}
	headers = {}

	assert refresh_access_token(client, headers, anyrouter_config())

	client.post.assert_called_once_with(
		'https://anyrouter.top/api/user/auth/refresh',
		headers=headers,
		timeout=30,
	)
	assert headers['Authorization'] == 'Bearer ' + 'access-token'


def test_get_user_info_refreshes_auth_after_unauthorized_response():
	client = MagicMock()
	unauthorized = MagicMock(status_code=401)
	authorized = MagicMock(status_code=200)
	authorized.json.return_value = {'success': True, 'data': {'quota': 1_000_000, 'used_quota': 250_000}}
	client.get.side_effect = [unauthorized, authorized]
	client.post.return_value.status_code = 200
	client.post.return_value.json.return_value = {'success': True, 'data': {'access_token': 'access-token'}}
	headers = {}

	result = get_user_info(client, headers, 'https://anyrouter.top/api/user/self', anyrouter_config())

	assert result['success']
	assert result['quota'] == 2
	assert result['used_quota'] == 0.5
	assert headers['Authorization'] == 'Bearer ' + 'access-token'
	assert client.get.call_count == 2


def test_execute_check_in_falls_back_to_current_anyrouter_endpoint_on_404():
	client = MagicMock()
	legacy_response = MagicMock(status_code=404)
	current_response = MagicMock(status_code=200)
	current_response.json.return_value = {'success': True}
	client.post.side_effect = [legacy_response, current_response]
	client.get.return_value.status_code = 200
	client.get.return_value.json.return_value = {'data': {'checkin_nonce': 'nonce'}}
	headers = {'new-api-user': '12345'}

	assert execute_check_in(client, 'account', anyrouter_config(), headers)

	assert [call.args[0] for call in client.post.call_args_list] == [
		'https://anyrouter.top/api/user/sign_in',
		'https://anyrouter.top/api/user/checkin',
	]
	assert client.get.call_args.args[0].startswith('https://anyrouter.top/api/user/checkin?month=')
	checkin_headers = client.post.call_args.kwargs['headers']
	timestamp = checkin_headers['X-Checkin-Timestamp']
	assert re.fullmatch(r'\d+', timestamp)
	assert (
		checkin_headers['X-Checkin-Signature'] == hashlib.sha256(f'12345:{timestamp}:nonce'.encode('utf-8')).hexdigest()
	)


def test_execute_check_in_skips_current_request_if_already_checked_in():
	client = MagicMock()
	client.post.return_value.status_code = 404
	client.get.return_value.status_code = 200
	client.get.return_value.json.return_value = {'data': {'stats': {'checked_in_today': True}}}

	assert execute_check_in(client, 'account', anyrouter_config(), {})

	client.post.assert_called_once()


def test_execute_check_in_does_not_fallback_for_non_404_response():
	client = MagicMock()
	client.post.return_value.status_code = 401

	assert not execute_check_in(client, 'account', anyrouter_config(), {})

	client.post.assert_called_once()


def test_execute_check_in_keeps_custom_provider_endpoint_unchanged():
	client = MagicMock()
	client.post.return_value.status_code = 404
	provider = ProviderConfig(name='custom', domain='https://example.com')

	assert not execute_check_in(client, 'account', provider, {})

	client.post.assert_called_once_with(
		'https://example.com/api/user/sign_in',
		headers={
			'Content-Type': 'application/json',
			'X-Requested-With': 'XMLHttpRequest',
		},
		timeout=30,
	)
