<?php

/*
	FusionPBX
	Version: MPL 1.1

	The contents of this file are subject to the Mozilla Public License Version
	1.1 (the "License"); you may not use this file except in compliance with
	the License.
*/

/**
 * Resolves the extensions visible to an authenticated Operator Panel user.
 */
class operator_panel_visibility {

	private $domain_uuid;
	private $domain_name = '';
	private $user_uuid;
	private $permissions;
	private $allowed_call_groups = [];
	private $allowed_extension_uuids = [];
	private $allowed_extension_numbers = [];
	private $extension_rows = [];
	private $valid = false;

	/**
	 * @param string $domain_uuid Authenticated selected-domain UUID.
	 * @param string $user_uuid Authenticated user UUID.
	 * @param array $permissions Authenticated permission map.
	 */
	public function __construct(string $domain_uuid, string $user_uuid, array $permissions) {
		$this->domain_uuid = trim($domain_uuid);
		$this->user_uuid = trim($user_uuid);
		$this->permissions = $permissions;

		if (!is_uuid($this->domain_uuid) || !is_uuid($this->user_uuid)) {
			return;
		}

		$this->load();
	}

	/**
	 * Split comma- or semicolon-separated Call Groups into exact tokens.
	 */
	public static function tokenize_call_groups($value): array {
		$tokens = [];
		foreach (preg_split('/[,;]/', (string) $value) ?: [] as $token) {
			$token = trim($token);
			if ($token !== '') {
				$tokens[$token] = $token;
			}
		}
		return array_values($tokens);
	}

	public function is_valid(): bool {
		return $this->valid;
	}

	public function can_view_all(): bool {
		return isset($this->permissions['operator_panel_view_all']);
	}

	public function domain_uuid(): string {
		return $this->domain_uuid;
	}

	public function domain_name(): string {
		return $this->domain_name;
	}

	public function user_uuid(): string {
		return $this->user_uuid;
	}

	public function allowed_call_groups(): array {
		return array_values($this->allowed_call_groups);
	}

	public function allowed_extension_uuids(): array {
		return array_values($this->allowed_extension_uuids);
	}

	public function allowed_extension_numbers(): array {
		return array_values($this->allowed_extension_numbers);
	}

	public function extension_rows(): array {
		return $this->extension_rows;
	}

	public function allows_extension_uuid(string $extension_uuid): bool {
		return $this->valid && isset($this->allowed_extension_uuids[$extension_uuid]);
	}

	public function allows_extension_number(string $extension): bool {
		return $this->valid && isset($this->allowed_extension_numbers[trim($extension)]);
	}

	/**
	 * Return candidate extension numbers from a channel/registration payload.
	 */
	public static function extract_event_extension_candidates(array $event): array {
		$candidates = [];
		$fields = [
			'extension',
			'channel_presence_id',
			'caller_caller_id_number',
			'caller_destination_number',
			'caller_id_number',
			'destination_number',
			'variable_referred_by_user',
			'valet_extension',
		];
		foreach ($fields as $field) {
			$value = trim((string) ($event[$field] ?? ''));
			if ($value === '') continue;
			if (strpos($value, '@') !== false) {
				$value = trim((string) explode('@', $value, 2)[0]);
			}
			if ($value !== '') {
				$candidates[$value] = $value;
			}
		}
		return array_values($candidates);
	}

	public function event_extension_candidates(array $event): array {
		return self::extract_event_extension_candidates($event);
	}

	public function allows_event(array $event): bool {
		foreach (self::extract_event_extension_candidates($event) as $extension) {
			if ($this->allows_extension_number($extension)) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Verify that a live FreeSWITCH leg belongs to this domain and scope.
	 *
	 * @param string $uuid Channel UUID.
	 * @param callable $getvar function(string $uuid, string $variable): string
	 */
	public function allows_channel_uuid(string $uuid, callable $getvar): bool {
		if (!$this->valid || !is_uuid($uuid)) {
			return false;
		}

		$domain_uuid = trim((string) $getvar($uuid, 'domain_uuid'));
		$domain_name = trim((string) $getvar($uuid, 'domain_name'));
		$context = trim((string) $getvar($uuid, 'context'));
		$presence = trim((string) $getvar($uuid, 'channel_presence_id'));

		$domain_matches = ($domain_uuid !== '' && hash_equals($this->domain_uuid, $domain_uuid));
		if (!$domain_matches && $this->domain_name !== '') {
			$presence_domain = strpos($presence, '@') !== false ? trim((string) explode('@', $presence, 2)[1]) : '';
			$domain_matches = ($domain_name === $this->domain_name || $context === $this->domain_name || $presence_domain === $this->domain_name);
		}
		if (!$domain_matches) {
			return false;
		}

		$event = [
			'channel_presence_id' => $presence,
			'caller_caller_id_number' => $getvar($uuid, 'caller_caller_id_number'),
			'caller_destination_number' => $getvar($uuid, 'caller_destination_number'),
			'caller_id_number' => $getvar($uuid, 'caller_id_number'),
			'destination_number' => $getvar($uuid, 'destination_number'),
			'variable_referred_by_user' => $getvar($uuid, 'referred_by_user'),
		];
		return $this->allows_event($event);
	}

	private function load(): void {
		try {
			$database = database::new();
			$this->domain_name = (string) ($database->select(
				"SELECT domain_name FROM v_domains WHERE domain_uuid = :domain_uuid",
				[':domain_uuid' => $this->domain_uuid],
				'column'
			) ?? '');
			if ($this->domain_name === '') {
				return;
			}

			if (!$this->can_view_all()) {
				$rows = $database->select(
					"SELECT DISTINCT m.call_group "
					. "FROM v_operator_panel_group_call_groups AS m "
					. "INNER JOIN v_user_groups AS ug ON ug.group_uuid = m.group_uuid "
					. "AND ug.domain_uuid = m.domain_uuid "
					. "WHERE m.domain_uuid = :domain_uuid AND ug.user_uuid = :user_uuid",
					[':domain_uuid' => $this->domain_uuid, ':user_uuid' => $this->user_uuid],
					'all'
				) ?: [];
				foreach ($rows as $row) {
					$call_group = trim((string) ($row['call_group'] ?? ''));
					if ($call_group !== '') {
						$this->allowed_call_groups[$call_group] = $call_group;
					}
				}
			}

			$rows = $database->select(
				"SELECT extension_uuid, extension, call_group FROM v_extensions "
				. "WHERE domain_uuid = :domain_uuid AND enabled = 'true'",
				[':domain_uuid' => $this->domain_uuid],
				'all'
			) ?: [];

			foreach ($rows as $row) {
				$allowed = $this->can_view_all();
				if (!$allowed) {
					foreach (self::tokenize_call_groups($row['call_group'] ?? '') as $token) {
						if (isset($this->allowed_call_groups[$token])) {
							$allowed = true;
							break;
						}
					}
				}
				if (!$allowed) continue;

				$extension_uuid = trim((string) ($row['extension_uuid'] ?? ''));
				$extension = trim((string) ($row['extension'] ?? ''));
				if (is_uuid($extension_uuid) && $extension !== '') {
					$this->allowed_extension_uuids[$extension_uuid] = $extension_uuid;
					$this->allowed_extension_numbers[$extension] = $extension;
					$this->extension_rows[] = $row;
				}
			}
			$this->valid = true;
		} catch (\Throwable $e) {
			$this->valid = false;
			$this->allowed_call_groups = [];
			$this->allowed_extension_uuids = [];
			$this->allowed_extension_numbers = [];
			$this->extension_rows = [];
		}
	}
}
