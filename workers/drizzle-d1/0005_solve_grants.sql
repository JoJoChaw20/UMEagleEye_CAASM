CREATE TABLE IF NOT EXISTS `solve_grants` (
	`run_id` text NOT NULL,
	`step_index` integer NOT NULL,
	`nonce` text NOT NULL,
	`issued_at` text NOT NULL,
	`expires_at` text NOT NULL,
	PRIMARY KEY(`run_id`, `step_index`)
);
