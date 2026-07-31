<?php

/*
	FusionPBX
	Version: MPL 1.1

	The contents of this file are subject to the Mozilla Public License Version
	1.1 (the "License"); you may not use this file except in compliance with
	the License.
*/

require_once dirname(__DIR__, 2) . '/resources/require.php';
require_once 'resources/check_auth.php';

if (!permission_exists('operator_panel_group_access')) {
	echo 'access denied';
	exit;
}

global $database;

$language = new text;
$text = $language->get();
$domain_uuid = (string) ($_SESSION['domain_uuid'] ?? '');
$user_uuid = (string) ($_SESSION['user_uuid'] ?? '');

if (!is_uuid($domain_uuid) || !is_uuid($user_uuid)) {
	echo 'access denied';
	exit;
}

// Only offer groups that are assigned to at least one user in this domain.
$groups = $database->select(
	"SELECT DISTINCT g.group_uuid, g.group_name "
	. "FROM v_groups AS g "
	. "INNER JOIN v_user_groups AS ug ON ug.group_uuid = g.group_uuid "
	. "WHERE ug.domain_uuid = :domain_uuid "
	. "ORDER BY g.group_name",
	[':domain_uuid' => $domain_uuid],
	'all'
) ?: [];
$group_map = [];
foreach ($groups as $group) {
	if (is_uuid($group['group_uuid'] ?? '')) {
		$group_map[$group['group_uuid']] = $group['group_name'] ?? '';
	}
}

// Build the exact set of Call Group tokens currently used by enabled extensions.
$extension_call_groups = $database->select(
	"SELECT call_group FROM v_extensions WHERE domain_uuid = :domain_uuid AND enabled = 'true'",
	[':domain_uuid' => $domain_uuid],
	'all'
) ?: [];
$call_group_map = [];
foreach ($extension_call_groups as $row) {
	foreach (operator_panel_visibility::tokenize_call_groups($row['call_group'] ?? '') as $call_group) {
		$call_group_map[$call_group] = $call_group;
	}
}
natcasesort($call_group_map);

$selected_group_uuid = trim((string) ($_POST['group_uuid'] ?? $_GET['group_uuid'] ?? ''));
if ($selected_group_uuid !== '' && !isset($group_map[$selected_group_uuid])) {
	$selected_group_uuid = '';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
	$token = new token;
	if (!$token->validate($_SERVER['PHP_SELF'])) {
		message::add($text['message-invalid_token'] ?? 'Invalid token', 'negative');
		header('Location: call_group_access.php');
		exit;
	}
	if ($selected_group_uuid === '') {
		message::add($text['message-operator_panel_group_required'] ?? 'Select a group.', 'negative');
		header('Location: call_group_access.php');
		exit;
	}

	$selected_call_groups = $_POST['call_groups'] ?? [];
	if (!is_array($selected_call_groups)) {
		$selected_call_groups = [];
	}
	$selected = [];
	foreach ($selected_call_groups as $call_group) {
		$call_group = trim((string) $call_group);
		if (isset($call_group_map[$call_group])) {
			$selected[$call_group] = $call_group;
		}
	}

	$save_ok = $database->execute('BEGIN') !== false;
	$save_ok = $save_ok && $database->execute(
		"DELETE FROM v_operator_panel_group_call_groups "
		. "WHERE domain_uuid = :domain_uuid AND group_uuid = :group_uuid",
		[':domain_uuid' => $domain_uuid, ':group_uuid' => $selected_group_uuid]
	) !== false;
	$now = date('Y-m-d H:i:s');
	foreach ($selected as $call_group) {
		$save_ok = $save_ok && $database->execute(
			"INSERT INTO v_operator_panel_group_call_groups "
			. "(operator_panel_group_call_group_uuid, domain_uuid, group_uuid, call_group, insert_date, insert_user, update_date, update_user) "
			. "VALUES (:mapping_uuid, :domain_uuid, :group_uuid, :call_group, :insert_date, :insert_user, :update_date, :update_user)",
			[
				':mapping_uuid' => uuid(),
				':domain_uuid' => $domain_uuid,
				':group_uuid' => $selected_group_uuid,
				':call_group' => $call_group,
				':insert_date' => $now,
				':insert_user' => $user_uuid,
				':update_date' => $now,
				':update_user' => $user_uuid,
			]
		) !== false;
	}
	if ($save_ok) {
		$save_ok = $database->execute('COMMIT') !== false;
		if (!$save_ok) {
			$database->execute('ROLLBACK');
		}
	}
	else {
		$database->execute('ROLLBACK');
	}
	if (!$save_ok) {
		message::add($text['message-operator_panel_group_access_failed'] ?? 'Unable to save Call Group access.', 'negative');
		header('Location: call_group_access.php?group_uuid=' . urlencode($selected_group_uuid));
		exit;
	}

	message::add($text['message-operator_panel_group_access_saved'] ?? 'Call Group access saved.', 'positive');
	header('Location: call_group_access.php?group_uuid=' . urlencode($selected_group_uuid));
	exit;
}

$assigned = [];
if ($selected_group_uuid !== '') {
	$rows = $database->select(
		"SELECT call_group FROM v_operator_panel_group_call_groups "
		. "WHERE domain_uuid = :domain_uuid AND group_uuid = :group_uuid",
		[':domain_uuid' => $domain_uuid, ':group_uuid' => $selected_group_uuid],
		'all'
	) ?: [];
	foreach ($rows as $row) {
		$call_group = trim((string) ($row['call_group'] ?? ''));
		if ($call_group !== '') {
			$assigned[$call_group] = true;
		}
	}
}

$document['title'] = $text['title-operator_panel_group_access'] ?? 'Operator Panel Call Group Access';
require_once 'resources/header.php';

$token_object = new token;
$form_token = $token_object->create($_SERVER['PHP_SELF']);

echo "<div class='action_bar' id='action_bar'>\n";
echo "\t<div class='heading'><b>" . escape($document['title']) . "</b></div>\n";
echo "\t<div class='actions'><a class='btn btn-default' href='index.php'>" . escape($text['button-back'] ?? 'Back') . "</a></div>\n";
echo "\t<div style='clear:both;'></div>\n";
echo "</div>\n";

echo "<form method='get' action='call_group_access.php'>\n";
echo "<div class='card'><div class='card-body'>\n";
echo "<label for='group_uuid'>" . escape($text['label-operator_panel_group'] ?? 'FusionPBX Group') . "</label>\n";
echo "<select class='formfld' id='group_uuid' name='group_uuid' onchange='this.form.submit()'>\n";
echo "<option value=''>" . escape($text['label-select'] ?? 'Select') . "</option>\n";
foreach ($groups as $group) {
	$group_uuid = (string) ($group['group_uuid'] ?? '');
	$selected_attribute = $group_uuid === $selected_group_uuid ? " selected='selected'" : '';
	echo "<option value='" . escape($group_uuid) . "'" . $selected_attribute . ">" . escape($group['group_name'] ?? '') . "</option>\n";
}
echo "</select>\n";
echo "</div></div>\n";
echo "</form>\n";

if ($selected_group_uuid !== '') {
	echo "<form method='post' action='call_group_access.php'>\n";
	echo "<input type='hidden' name='" . escape($form_token['name']) . "' value='" . escape($form_token['hash']) . "'>\n";
	echo "<input type='hidden' name='group_uuid' value='" . escape($selected_group_uuid) . "'>\n";
	echo "<div class='card mt-3'><div class='card-body'>\n";
	echo "<div><b>" . escape($text['label-operator_panel_call_groups'] ?? 'Allowed Call Groups') . "</b></div>\n";
	if (empty($call_group_map)) {
		echo "<div class='text-muted'>" . escape($text['message-operator_panel_no_call_groups'] ?? 'No Call Groups were found on enabled extensions.') . "</div>\n";
	}
	foreach ($call_group_map as $call_group) {
		$id = 'call_group_' . md5($call_group);
		$checked = isset($assigned[$call_group]) ? " checked='checked'" : '';
		echo "<div><label for='" . escape($id) . "'><input type='checkbox' id='" . escape($id) . "' name='call_groups[]' value='" . escape($call_group) . "'" . $checked . "> " . escape($call_group) . "</label></div>\n";
	}
	echo "<div class='mt-3'><button type='submit' class='btn btn-primary'>" . escape($text['button-save'] ?? 'Save') . "</button></div>\n";
	echo "</div></div>\n";
	echo "</form>\n";
}

require_once 'resources/footer.php';
