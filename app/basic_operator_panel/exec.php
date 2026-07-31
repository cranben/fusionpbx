<?php
/* $Id$ */
/*
	v_exec.php
	Copyright (C) 2008-2023 Mark J Crane
	All rights reserved.

	Redistribution and use in source and binary forms, with or without
	modification, are permitted provided that the following conditions are met:

	1. Redistributions of source code must retain the above copyright notice,
	   this list of conditions and the following disclaimer.

	2. Redistributions in binary form must reproduce the above copyright
	   notice, this list of conditions and the following disclaimer in the
	   documentation and/or other materials provided with the distribution.

	THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
	INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
	AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
	AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
	OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
	SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
	INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
	CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
	ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
	POSSIBILITY OF SUCH DAMAGE.
*/

//includes files
	require_once dirname(__DIR__, 2) . "/resources/require.php";
	require_once "resources/check_auth.php";

//check permissions
	if (!permission_exists('operator_panel_view')) {
		echo "access denied";
		exit;
	}

//validate the request token
	$token = new token;
	if (!$token->validate('/app/basic_operator_panel/exec.php')) {
		http_response_code(403);
		echo 'access denied';
		exit;
	}

//allow only known commands with their specific permission
	$switch_cmd = trim($_GET['cmd'] ?? '');
	$permission_map = [
		'originate' => 'operator_panel_originate',
		'uuid_transfer' => 'operator_panel_manage',
		'uuid_record' => 'operator_panel_record',
		'uuid_eavesdrop' => 'operator_panel_eavesdrop',
		'uuid_kill' => 'operator_panel_hangup',
	];
	if (empty($permission_map[$switch_cmd]) || !permission_exists($permission_map[$switch_cmd])) {
		http_response_code(403);
		echo 'access denied';
		exit;
	}

//load the centralized extension and channel scope
	$operator_panel = new basic_operator_panel;
	$uuid_pattern = '/[^-A-Fa-f0-9]/';
	$num_pattern = '/[^-A-Za-z0-9()*#]/';

	$user_extensions = [];
	if (!empty($_SESSION['user']['extensions']) && is_array($_SESSION['user']['extensions'])) {
		foreach ($_SESSION['user']['extensions'] as $extension) {
			if (is_array($extension)) {
				$extension = $extension['destination'] ?? $extension['extension'] ?? '';
			}
			$extension = trim((string) $extension);
			if ($extension !== '') {
				$user_extensions[$extension] = true;
			}
		}
	}
	if (!empty($_SESSION['user']['extension']) && is_array($_SESSION['user']['extension'])) {
		foreach ($_SESSION['user']['extension'] as $extension) {
			if (is_array($extension)) {
				$extension = $extension['destination'] ?? $extension['extension'] ?? '';
			}
			$extension = trim((string) $extension);
			if ($extension !== '') {
				$user_extensions[$extension] = true;
			}
		}
	}

//build an authorized FreeSWITCH command
	$api_cmd = '';
	switch ($switch_cmd) {
		case 'originate':
			$source = preg_replace($num_pattern, '', $_GET['source'] ?? '');
			$destination = preg_replace($num_pattern, '', $_GET['destination'] ?? '');
			if (
				$source === '' ||
				$destination === '' ||
				empty($user_extensions[$source]) ||
				!$operator_panel->is_authorized_extension($source) ||
				!$operator_panel->is_authorized_extension($destination)
			) {
				http_response_code(403);
				echo 'access denied';
				exit;
			}
			$api_cmd = 'bgapi originate {sip_auto_answer=true,origination_caller_id_number='.$source.',sip_h_Call-Info=_undef_}user/'.$source.'@'.$_SESSION['domain_name'].' '.$destination.' XML '.trim($_SESSION['user_context']);
			break;

		case 'uuid_record':
			$uuid = preg_replace($uuid_pattern, '', $_GET['uuid'] ?? '');
			if (!is_uuid($uuid) || $operator_panel->authorized_channel_extension($uuid) === '') {
				http_response_code(403);
				echo 'access denied';
				exit;
			}
			$api_cmd = 'uuid_record '.$uuid.' start '.$settings->get('switch', 'recordings').'/'.$_SESSION['domain_name'].'/archive/'.date('Y/M/d').'/'.$uuid.'.wav';
			break;

		case 'uuid_transfer':
			$uuid = preg_replace($uuid_pattern, '', $_GET['uuid'] ?? '');
			$destination = preg_replace($num_pattern, '', $_GET['destination'] ?? '');
			if (
				!is_uuid($uuid) ||
				$destination === '' ||
				$operator_panel->authorized_channel_extension($uuid) === '' ||
				!$operator_panel->is_authorized_extension($destination)
			) {
				http_response_code(403);
				echo 'access denied';
				exit;
			}
			$api_cmd = 'uuid_transfer '.$uuid.' '.$destination.' XML '.trim($_SESSION['user_context']);
			break;

		case 'uuid_eavesdrop':
			$chan_uuid = preg_replace($uuid_pattern, '', $_GET['chan_uuid'] ?? '');
			$ext = preg_replace($num_pattern, '', $_GET['ext'] ?? '');
			$destination = preg_replace($num_pattern, '', $_GET['destination'] ?? '');
			if (
				!is_uuid($chan_uuid) ||
				$operator_panel->authorized_channel_extension($chan_uuid) === '' ||
				!$operator_panel->is_authorized_extension($ext) ||
				!$operator_panel->is_authorized_extension($destination) ||
				empty($user_extensions[$destination])
			) {
				http_response_code(403);
				echo 'access denied';
				exit;
			}
			$language = new text;
			$text = $language->get();
			$api_cmd = 'bgapi originate {origination_caller_id_name='.$text['label-eavesdrop'].',origination_caller_id_number='.$ext.'}user/'.$destination.'@'.$_SESSION['domain_name'].' &eavesdrop('.$chan_uuid.')';
			break;

		case 'uuid_kill':
			$call_id = preg_replace($uuid_pattern, '', $_GET['call_id'] ?? '');
			if (!is_uuid($call_id) || $operator_panel->authorized_channel_extension($call_id) === '') {
				http_response_code(403);
				echo 'access denied';
				exit;
			}
			$api_cmd = 'uuid_kill '.$call_id;
			break;
	}

//run the authorized command
	if ($api_cmd !== '') {
		event_socket::api($api_cmd);
	}


?>