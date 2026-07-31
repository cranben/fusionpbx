<?php

/*
	FusionPBX
	Version: MPL 1.1

	The contents of this file are subject to the Mozilla Public License Version
	1.1 (the "License"); you may not use this file except in compliance with
	the License.
*/

/**
 * Drops scoped Operator Panel broadcasts not tied to a visible extension.
 */
class operator_panel_extension_filter implements filter {

	private $allowed_extensions = [];
	private $domain_uuid;
	private $domain_name;

	public function __construct(string $domain_uuid, string $domain_name, array $allowed_extensions) {
		$this->domain_uuid = $domain_uuid;
		$this->domain_name = $domain_name;
		foreach ($allowed_extensions as $extension) {
			$extension = trim((string) $extension);
			if ($extension !== '') {
				$this->allowed_extensions[$extension] = true;
			}
		}
	}

	public function __invoke(string $key, $value): ?bool {
		if ($key !== '_operator_panel_scope_extensions') {
			return true;
		}
		if (!is_array($value) || !isset($value['extensions']) || !is_array($value['extensions'])) {
			return null;
		}
		$event_domain_uuid = trim((string) ($value['domain_uuid'] ?? ''));
		$event_domain_name = trim((string) ($value['domain_name'] ?? ''));
		if ($event_domain_uuid !== '') {
			if (!hash_equals($this->domain_uuid, $event_domain_uuid)) {
				return null;
			}
		} elseif ($event_domain_name === '' || !hash_equals($this->domain_name, $event_domain_name)) {
			return null;
		}
		foreach ($value['extensions'] as $extension) {
			if (isset($this->allowed_extensions[trim((string) $extension)])) {
				// Remove the internal marker while retaining the message.
				return false;
			}
		}
		return null;
	}
}
