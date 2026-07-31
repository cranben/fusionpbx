<?php

/*
	FusionPBX
	Version: MPL 1.1
*/

//includes files
	require_once dirname(__DIR__, 2) . "/resources/require.php";
	require_once "resources/check_auth.php";

//check permissions
	if (!permission_exists('operator_panel_group_access')) {
		echo "access denied";
		exit;
	}

//add multi-lingual support
	$language = new text;
	$text = $language->get();

//get the available FusionPBX groups
	$sql = "select group_uuid, domain_uuid, group_name ";
	$sql .= "from v_groups ";
	$sql .= "where domain_uuid = :domain_uuid or domain_uuid is null ";
	$sql .= "order by domain_uuid desc, group_name asc ";
	$parameters['domain_uuid'] = $_SESSION['domain_uuid'];
	$groups = $database->select($sql, $parameters, 'all');
	unset($sql, $parameters);

//get the exact Call Group tokens used by enabled extensions in this domain
	$sql = "select call_group ";
	$sql .= "from v_extensions ";
	$sql .= "where domain_uuid = :domain_uuid ";
	$sql .= "and enabled = 'true' ";
	$sql .= "and call_group is not null ";
	$sql .= "and call_group <> '' ";
	$sql .= "order by call_group asc ";
	$parameters['domain_uuid'] = $_SESSION['domain_uuid'];
	$extension_call_groups = $database->select($sql, $parameters, 'all');
	unset($sql, $parameters);

	$available_call_groups = [];
	if (is_array($extension_call_groups)) {
		foreach ($extension_call_groups as $row) {
			foreach (basic_operator_panel::call_group_tokens($row['call_group']) as $call_group) {
				$available_call_groups[$call_group] = $call_group;
			}
		}
	}
	ksort($available_call_groups);

//select and validate the requested FusionPBX group
	$group_uuid = $_POST['group_uuid'] ?? $_GET['group_uuid'] ?? '';
	if (empty($group_uuid) && !empty($groups[0]['group_uuid'])) {
		$group_uuid = $groups[0]['group_uuid'];
	}

	$selected_group = null;
	if (is_uuid($group_uuid) && is_array($groups)) {
		foreach ($groups as $group) {
			if ($group['group_uuid'] === $group_uuid) {
				$selected_group = $group;
				break;
			}
		}
	}
	if (empty($selected_group)) {
		$group_uuid = '';
	}

//get existing mappings for the selected group and domain
	$assigned_call_groups = [];
	$existing_mappings = [];
	if (is_uuid($group_uuid)) {
		$sql = "select basic_operator_panel_group_call_group_uuid, call_group ";
		$sql .= "from v_basic_operator_panel_group_call_groups ";
		$sql .= "where domain_uuid = :domain_uuid ";
		$sql .= "and group_uuid = :group_uuid ";
		$sql .= "order by call_group asc ";
		$parameters['domain_uuid'] = $_SESSION['domain_uuid'];
		$parameters['group_uuid'] = $group_uuid;
		$rows = $database->select($sql, $parameters, 'all');
		unset($sql, $parameters);

		if (is_array($rows)) {
			foreach ($rows as $row) {
				$call_group = trim((string) $row['call_group']);
				if ($call_group !== '') {
					$assigned_call_groups[$call_group] = $call_group;
					$existing_mappings[$call_group] = $row['basic_operator_panel_group_call_group_uuid'];
				}
			}
		}
	}

//save assignments
	if ($_SERVER['REQUEST_METHOD'] === 'POST' && is_uuid($group_uuid)) {
		$token = new token;
		if (!$token->validate($_SERVER['PHP_SELF'])) {
			message::add($text['message-invalid_token'], 'negative');
			header('Location: call_group_access.php?group_uuid='.urlencode($group_uuid));
			exit;
		}

		$selected_call_groups = [];
		if (!empty($_POST['call_groups']) && is_array($_POST['call_groups'])) {
			foreach ($_POST['call_groups'] as $call_group) {
				$call_group = trim((string) $call_group);
				if (isset($available_call_groups[$call_group])) {
					$selected_call_groups[$call_group] = $call_group;
				}
			}
		}

		$delete = array_diff_key($existing_mappings, $selected_call_groups);
		$add = array_diff_key($selected_call_groups, $existing_mappings);
		$permissions = permissions::new();

		if (!empty($delete)) {
			$x = 0;
			foreach ($delete as $mapping_uuid) {
				$array['basic_operator_panel_group_call_groups'][$x]['basic_operator_panel_group_call_group_uuid'] = $mapping_uuid;
				$x++;
			}
			$permissions->add('basic_operator_panel_group_call_group_delete', 'temp');
			$database->delete($array);
			$permissions->delete('basic_operator_panel_group_call_group_delete', 'temp');
			unset($array);
		}

		if (!empty($add)) {
			$x = 0;
			foreach ($add as $call_group) {
				$array['basic_operator_panel_group_call_groups'][$x]['basic_operator_panel_group_call_group_uuid'] = uuid();
				$array['basic_operator_panel_group_call_groups'][$x]['domain_uuid'] = $_SESSION['domain_uuid'];
				$array['basic_operator_panel_group_call_groups'][$x]['group_uuid'] = $group_uuid;
				$array['basic_operator_panel_group_call_groups'][$x]['call_group'] = $call_group;
				$array['basic_operator_panel_group_call_groups'][$x]['insert_date'] = 'now()';
				$array['basic_operator_panel_group_call_groups'][$x]['insert_user'] = 'user_uuid()';
				$x++;
			}
			$permissions->add('basic_operator_panel_group_call_group_add', 'temp');
			$database->save($array);
			$permissions->delete('basic_operator_panel_group_call_group_add', 'temp');
			unset($array);
		}

		message::add($text['message-update']);
		header('Location: call_group_access.php?group_uuid='.urlencode($group_uuid));
		exit;
	}

//create token
	$object = new token;
	$token = $object->create($_SERVER['PHP_SELF']);

//show the header
	$document['title'] = $text['title-call_group_access'] ?? 'Operator Panel Call Group Access';
	require_once "resources/header.php";

//show the content
	echo "<form method='post' action='call_group_access.php'>\n";
	echo "<div class='action_bar' id='action_bar'>\n";
	echo "	<div class='heading'><b>".escape($document['title'])."</b></div>\n";
	echo "	<div class='actions'>\n";
	echo button::create(['type'=>'button','label'=>$text['button-back'],'icon'=>'chevron-left','link'=>'index.php']);
	if (is_uuid($group_uuid)) {
		echo button::create(['type'=>'submit','label'=>$text['button-save'],'icon'=>$settings->get('theme', 'button_icon_save')]);
	}
	echo "	</div>\n";
	echo "	<div style='clear: both;'></div>\n";
	echo "</div>\n";

	echo "<div class='card'>\n";
	echo "<table width='100%' cellpadding='0' cellspacing='0' border='0'>\n";
	echo "<tr>\n";
	echo "	<td class='vncell'>".escape($text['label-group'])."</td>\n";
	echo "	<td class='vtable'>\n";
	echo "		<select class='formfld' name='group_uuid' onchange=\"window.location='call_group_access.php?group_uuid='+encodeURIComponent(this.value);\">\n";
	if (is_array($groups)) {
		foreach ($groups as $group) {
			$label = $group['group_name'];
			if (!empty($group['domain_uuid'])) {
				$label .= '@'.$_SESSION['domain_name'];
			}
			echo "			<option value='".escape($group['group_uuid'])."' ".($group['group_uuid'] === $group_uuid ? "selected='selected'" : '').">".escape($label)."</option>\n";
		}
	}
	echo "		</select>\n";
	echo "	</td>\n";
	echo "</tr>\n";
	echo "<tr>\n";
	echo "	<td class='vncell' valign='top'>".escape($text['label-allowed_call_groups'] ?? 'Allowed Call Groups')."</td>\n";
	echo "	<td class='vtable'>\n";
	if (!empty($available_call_groups)) {
		$x = 0;
		foreach ($available_call_groups as $call_group) {
			$checked = isset($assigned_call_groups[$call_group]) ? "checked='checked'" : '';
			echo "		<label style='display: block; margin-bottom: 5px;'>\n";
			echo "			<input type='checkbox' name='call_groups[]' value='".escape($call_group)."' ".$checked."> ".escape($call_group)."\n";
			echo "		</label>\n";
			$x++;
		}
	}
	else {
		echo escape($text['message-no_call_groups'] ?? 'No Call Groups were found on enabled extensions in this domain.');
	}
	echo "		<br>\n";
	echo escape($text['description-call_group_access'] ?? 'Select the extension Call Groups visible to members of this FusionPBX group.');
	echo "	</td>\n";
	echo "</tr>\n";
	echo "</table>\n";
	echo "</div>\n";
	echo "<input type='hidden' name='".$token['name']."' value='".$token['hash']."'>\n";
	echo "</form>\n";

//include the footer
	require_once "resources/footer.php";

?>

