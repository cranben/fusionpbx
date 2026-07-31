<?php
/*
	FusionPBX
	Version: MPL 1.1

	The contents of this file are subject to the Mozilla Public License Version
	1.1 (the "License"); you may not use this file except in compliance with
	the License. You may obtain a copy of the License at
	http://www.mozilla.org/MPL/

	Software distributed under the License is distributed on an "AS IS" basis,
	WITHOUT WARRANTY OF ANY KIND, either express or implied. See the License
	for the specific language governing rights and limitations under the
	License.

	The Original Code is FusionPBX

	The Initial Developer of the Original Code is
	Mark J Crane <markjcrane@fusionpbx.com>
	Portions created by the Initial Developer are Copyright (C) 2008-2019
	the Initial Developer. All Rights Reserved.

	Contributor(s):
	Mark J Crane <markjcrane@fusionpbx.com>
*/

/**
 * Define the operator_panel class
 */
	class basic_operator_panel {

		/**
		 * declare constant variables
		 */
		const app_name = 'basic_operator_panel';
		const app_uuid = 'dd3d173a-5d51-4231-ab22-b18c5b712bb2';

		/**
		 * Set in the constructor. Must be a database object and cannot be null.
		 * @var database Database Object
		 */
		private $database;

		/**
		 * Settings object set in the constructor. Must be a settings object and cannot be null.
		 * @var settings Settings Object
		 */
		private $settings;

		/**
		 * Domain UUID set in the constructor. This can be passed in through the $settings_array associative array or set in the session global array
		 * @var string
		 */
		public $domain_uuid;

		/**
		 * User UUID set in the constructor. This can be passed in through the $settings_array associative array or set in the session global array
		 * @var string
		 */
		private $user_uuid;

		/**
		 * Domain name set in the constructor. This can be passed in through the $settings_array associative array or set in the session global array
		 * @var string
		 */
		private $domain_name;

		/**
		 * Cached authorization data for the current request.
		 */
		private $view_all;
		private $allowed_call_groups;
		private $authorized_extensions;

		/**
		 * Initializes the object with domain and user UUIDs, domain name, and database objects.
		 *
		 * @param array $setting_array An optional array containing settings for this object. Defaults to an empty array.
		 */
		public function __construct(array $setting_array = []) {
			//set domain and user UUIDs
			$this->domain_uuid = $setting_array['domain_uuid'] ?? $_SESSION['domain_uuid'] ?? '';
			$this->user_uuid = $setting_array['user_uuid'] ?? $_SESSION['user_uuid'] ?? '';

			//set domain_name
			$this->domain_name = $setting_array['domain_name'] ?? $_SESSION['domain_name'] ?? '';

			//set objects
			$config = $setting_array['config'] ?? config::load();
			$this->database = $setting_array['database'] ?? database::new(['config' => $config]);
			$this->settings = $setting_array['settings'] ?? new settings(['database' => $this->database, 'domain_uuid' => $this->domain_uuid, 'user_uuid' => $this->user_uuid]);
		}

		/**
		 * Determine whether the current user can view every extension in the domain.
		 */
		public function can_view_all() {
			if (!isset($this->view_all)) {
				$this->view_all = permission_exists('operator_panel_view_all');
			}
			return $this->view_all;
		}

		/**
		 * Split the extension Call Group field into trimmed, exact tokens.
		 */
		public static function call_group_tokens($call_group) {
			$tokens = [];
			foreach (preg_split('/[;,]/', (string) $call_group) as $token) {
				$token = trim($token);
				if ($token !== '') {
					$tokens[$token] = $token;
				}
			}
			return array_values($tokens);
		}

		/**
		 * Return the union of Call Groups assigned to the current user's groups.
		 */
		public function allowed_call_groups() {
			if (isset($this->allowed_call_groups)) {
				return array_values($this->allowed_call_groups);
			}

			$this->allowed_call_groups = [];
			if ($this->can_view_all() || !is_uuid($this->domain_uuid) || !is_uuid($this->user_uuid)) {
				return $this->allowed_call_groups;
			}

			$sql = "select distinct m.call_group ";
			$sql .= "from v_basic_operator_panel_group_call_groups as m ";
			$sql .= "inner join v_user_groups as ug on ( ";
			$sql .= "ug.group_uuid = m.group_uuid and ug.domain_uuid = m.domain_uuid ";
			$sql .= ") ";
			$sql .= "where m.domain_uuid = :domain_uuid ";
			$sql .= "and ug.user_uuid = :user_uuid ";
			$sql .= "order by m.call_group asc ";
			$parameters['domain_uuid'] = $this->domain_uuid;
			$parameters['user_uuid'] = $this->user_uuid;
			$rows = $this->database->select($sql, $parameters, 'all');
			unset($sql, $parameters);

			if (is_array($rows)) {
				foreach ($rows as $row) {
					$call_group = trim((string) ($row['call_group'] ?? ''));
					if ($call_group !== '') {
						$this->allowed_call_groups[$call_group] = $call_group;
					}
				}
			}
			return array_values($this->allowed_call_groups);
		}

		/**
		 * Determine whether at least one exact Call Group token is authorized.
		 */
		public function call_group_is_authorized($call_group) {
			if ($this->can_view_all()) {
				return true;
			}

			$allowed = array_flip($this->allowed_call_groups());
			foreach (self::call_group_tokens($call_group) as $token) {
				if (isset($allowed[$token])) {
					return true;
				}
			}
			return false;
		}

		/**
		 * Filter extension rows using the current user's Operator Panel scope.
		 */
		public function filter_authorized_extensions($extensions) {
			if (!is_array($extensions) || $this->can_view_all()) {
				return is_array($extensions) ? $extensions : [];
			}

			foreach ($extensions as $index => $extension) {
				if (!$this->call_group_is_authorized($extension['call_group'] ?? '')) {
					unset($extensions[$index]);
				}
			}
			return array_values($extensions);
		}

		/**
		 * Return enabled extensions authorized in the selected domain.
		 */
		public function authorized_extensions() {
			if (isset($this->authorized_extensions)) {
				return $this->authorized_extensions;
			}

			$sql = "select extension_uuid, extension, number_alias, call_group ";
			$sql .= "from v_extensions ";
			$sql .= "where domain_uuid = :domain_uuid ";
			$sql .= "and enabled = 'true' ";
			$sql .= "order by extension asc ";
			$parameters['domain_uuid'] = $this->domain_uuid;
			$rows = $this->database->select($sql, $parameters, 'all');
			unset($sql, $parameters);

			$this->authorized_extensions = [];
			foreach ($this->filter_authorized_extensions($rows) as $row) {
				$this->authorized_extensions[(string) $row['extension']] = $row;
				if (!empty($row['number_alias'])) {
					$this->authorized_extensions[(string) $row['number_alias']] = $row;
				}
			}
			return $this->authorized_extensions;
		}

		/**
		 * Determine whether a number is an authorized enabled extension or alias.
		 */
		public function is_authorized_extension($extension) {
			$extensions = $this->authorized_extensions();
			return isset($extensions[(string) $extension]);
		}

		/**
		 * Resolve an authorized extension participating in a channel or peer leg.
		 */
		public function authorized_channel_extension($uuid) {
			if (!is_uuid($uuid)) {
				return '';
			}

			$extension = $this->authorized_channel_leg_extension($uuid);
			if ($extension !== '') {
				return $extension;
			}

			foreach (['other_leg_unique_id', 'bridge_uuid', 'signal_bond'] as $variable) {
				$peer_uuid = $this->switch_value(event_socket::api("uuid_getvar ".$uuid." ".$variable));
				if (is_uuid($peer_uuid) && $peer_uuid !== $uuid) {
					$extension = $this->authorized_channel_leg_extension($peer_uuid);
					if ($extension !== '') {
						return $extension;
					}
				}
			}
			return '';
		}

		/**
		 * Validate a single channel leg against both domain and extension scope.
		 */
		private function authorized_channel_leg_extension($uuid) {
			$domain_verified = false;
			$candidates = [];

			foreach (['channel_presence_id', 'presence_id'] as $variable) {
				$presence = $this->switch_value(event_socket::api("uuid_getvar ".$uuid." ".$variable));
				if ($presence !== '') {
					$parts = explode('@', $presence, 2);
					if (!empty($parts[0])) {
						$candidates[] = $parts[0];
					}
					if (!empty($parts[1]) && $parts[1] === $this->domain_name) {
						$domain_verified = true;
					}
				}
			}

			$channel_domain_uuid = $this->switch_value(event_socket::api("uuid_getvar ".$uuid." domain_uuid"));
			$channel_domain_name = $this->switch_value(event_socket::api("uuid_getvar ".$uuid." domain_name"));
			if ($channel_domain_uuid === $this->domain_uuid || $channel_domain_name === $this->domain_name) {
				$domain_verified = true;
			}
			if (!$domain_verified) {
				return '';
			}

			foreach ([
				'user_name',
				'sip_from_user',
				'caller_caller_id_number',
				'caller_id_number',
				'caller_destination_number',
				'destination_number',
			] as $variable) {
				$value = $this->switch_value(event_socket::api("uuid_getvar ".$uuid." ".$variable));
				if ($value !== '') {
					$candidates[] = $value;
				}
			}

			$extensions = $this->authorized_extensions();
			foreach (array_unique($candidates) as $candidate) {
				if (isset($extensions[$candidate])) {
					return (string) $extensions[$candidate]['extension'];
				}
			}
			return '';
		}

		/**
		 * Normalize FreeSWITCH uuid_getvar output.
		 */
		private function switch_value($value) {
			$value = trim((string) $value);
			if ($value === '' || $value === '_undef_' || stripos($value, '-ERR') === 0) {
				return '';
			}
			return $value;
		}

		/**
		 * Handles the call activity by retrieving extensions and their user status,
		 * sending a command to retrieve active calls, and building a response array.
		 *
		 * @return mixed The response array containing extension details and active call information.
		 */
		public function call_activity() {

			//define the global variable
				global $ext_user_status;

			//get the extensions and their user status
				$sql = "select ";
				$sql .= "e.extension, ";
				$sql .= "e.number_alias, ";
				$sql .= "e.effective_caller_id_name, ";
				$sql .= "e.effective_caller_id_number, ";
				$sql .= "e.call_group, ";
				$sql .= "e.description, ";
				$sql .= "u.user_uuid, ";
				$sql .= "u.user_status ";
				$sql .= "from ";
				$sql .= "v_extensions as e ";
				$sql .= "left outer join v_extension_users as eu on ( eu.extension_uuid = e.extension_uuid and eu.domain_uuid = :domain_uuid ) ";
				$sql .= "left outer join v_users as u on ( u.user_uuid = eu.user_uuid and u.domain_uuid = :domain_uuid ) ";
				$sql .= "where ";
				$sql .= "e.enabled = 'true' and ";
				$sql .= "e.domain_uuid = :domain_uuid ";
				$sql .= "order by ";
				$sql .= "e.extension asc ";
				$parameters['domain_uuid'] = $this->domain_uuid;
				$extensions = $this->database->select($sql, $parameters);
				$extensions = $this->filter_authorized_extensions($extensions);

			//store extension status by user uuid
				if (isset($extensions)) {
					foreach ($extensions as $row) {
						if ($row['user_uuid'] != '') {
							$ext_user_status[$row['user_uuid']] = $row['user_status'];
							unset($row['user_status']);
						}
					}
				}

			//send the command
				$switch_result = event_socket::api('show channels as json');
				if ($switch_result !== false) {
					$fp = true;
					$json_array = json_decode($switch_result, true);
				} else {
					$fp = false;
				}

			//build the response
				$array = [];
				$x = 0;
				if (isset($extensions)) {
					foreach ($extensions as $row) {
						$user = $row['extension'];
						if (!empty($row['number_alias'])) {
							$user = $row['number_alias'];
						}

						//add the extension details
							$array[$x] = $row;

						//set the call detail defaults
							$array[$x]["uuid"] = null;
							$array[$x]["direction"] = null;
							$array[$x]["created"] = null;
							$array[$x]["created_epoch"] = null;
							$array[$x]["name"] = null;
							$array[$x]["state"] = null;
							$array[$x]["cid_name"] = null;
							$array[$x]["cid_num"] = null;
							$array[$x]["ip_addr"] = null;
							$array[$x]["dest"] = null;
							$array[$x]["application"] = null;
							$array[$x]["application_data"] = null;
							$array[$x]["dialplan"] = null;
							$array[$x]["context"] = null;
							$array[$x]["read_codec"] = null;
							$array[$x]["read_rate"] = null;
							$array[$x]["read_bit_rate"] = null;
							$array[$x]["write_codec"] = null;
							$array[$x]["write_rate"] = null;
							$array[$x]["write_bit_rate"] = null;
							$array[$x]["secure"] = null;
							$array[$x]["hostname"] = null;
							$array[$x]["presence_id"] = null;
							$array[$x]["presence_data"] = null;
							$array[$x]["callstate"] = null;
							$array[$x]["callee_name"] = null;
							$array[$x]["callee_num"] = null;
							$array[$x]["callee_direction"] = null;
							$array[$x]["call_uuid"] = null;
							$array[$x]["sent_callee_name"] = null;
							$array[$x]["sent_callee_num"] = null;
							$array[$x]["destination"] = null;

						//add the active call details
							$found = false;
							if (isset($json_array['rows'])) {
								foreach ($json_array['rows'] as $field) {
									$presence_id = $field['presence_id'];
									$presence = explode("@", $presence_id);
									$presence_id = $presence[0];
									$presence_domain = $presence[1] ?? '';
									if ($user == $presence_id) {
										if ($presence_domain == $this->domain_name) {
											$found = true;
											break;
										}
									}
								}
							}

						//normalize the array
							if ($found) {
								$array[$x]["uuid"] =  $field['uuid'];
								$array[$x]["direction"] = $field['direction'];
								$array[$x]["created"] = $field['created'];
								$array[$x]["created_epoch"] = $field['created_epoch'];
								$array[$x]["name"] = $field['name'];
								$array[$x]["state"] = $field['state'];
								$array[$x]["cid_name"] = $field['cid_name'];
								$array[$x]["cid_num"] = $field['cid_num'];
								$array[$x]["ip_addr"] = $field['ip_addr'];
								$array[$x]["dest"] = $field['dest'];
								$array[$x]["application"] = $field['application'];
								$array[$x]["application_data"] = $field['application_data'];
								$array[$x]["dialplan"] = $field['dialplan'];
								$array[$x]["context"] = $field['context'];
								$array[$x]["read_codec"] = $field['read_codec'];
								$array[$x]["read_rate"] = $field['read_rate'];
								$array[$x]["read_bit_rate"] = $field['read_bit_rate'];
								$array[$x]["write_codec"] = $field['write_codec'];
								$array[$x]["write_rate"] = $field['write_rate'];
								$array[$x]["write_bit_rate"] = $field['write_bit_rate'];
								$array[$x]["secure"] = $field['secure'];
								$array[$x]["hostname"] = $field['hostname'];
								$array[$x]["presence_id"] = $field['presence_id'];
								$array[$x]["presence_data"] = $field['presence_data'];
								$array[$x]["callstate"] = $field['callstate'];
								$array[$x]["callee_name"] = $field['callee_name'];
								$array[$x]["callee_num"] = $field['callee_num'];
								$array[$x]["callee_direction"] = $field['callee_direction'];
								$array[$x]["call_uuid"] = $field['call_uuid'];
								$array[$x]["sent_callee_name"] = $field['sent_callee_name'];
								$array[$x]["sent_callee_num"] = $field['sent_callee_num'];
								$array[$x]["destination"] = $user;

								//calculate and set the call length
								$call_length_seconds = time() - $array[$x]["created_epoch"];
								$call_length_hour = floor($call_length_seconds/3600);
								$call_length_min = floor($call_length_seconds/60 - ($call_length_hour * 60));
								$call_length_sec = $call_length_seconds - (($call_length_hour * 3600) + ($call_length_min * 60));
								$call_length_min = sprintf("%02d", $call_length_min);
								$call_length_sec = sprintf("%02d", $call_length_sec);
								$call_length = $call_length_hour.':'.$call_length_min.':'.$call_length_sec;
								$array[$x]['call_length'] = $call_length;

								//send the command
								if ($field['state'] != '') {
									if ($fp) {
										if (is_uuid($field['uuid'])) {
											$switch_cmd = 'uuid_dump '.$field['uuid'].' json';
											$dump_result = event_socket::api($switch_cmd);
											if ($dump_result !== false) {
												$dump_array = json_decode($dump_result, true);
											}
											if (is_array($dump_array)) {
												foreach ($dump_array as $dump_var_name => $dump_var_value) {
													$array[$x][$dump_var_name] = $dump_var_value;
												}
											}
										}
									}
								}

							}

						//increment the row
							$x++;
					}
				}

				//reindex array using extension instead of auto-incremented value
				$result = array();
				if (is_array($array)) {
					foreach ($array as $index => $subarray) {
						$extension = $subarray['extension'];
						if (is_array($subarray)) foreach ($subarray as $field => $value) {
							$result[$extension][$field] = $array[$index][$field];
							unset($array[$index][$field]);
						}
						unset($array[$subarray['extension']]['extension']);
						unset($array[$index]);
					}
				}

			//return array
				return $result;
		}
	}
