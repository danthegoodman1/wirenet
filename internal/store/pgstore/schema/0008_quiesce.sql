-- Only explicit quiesce has a shared deadline. NULL keeps the ordinary
-- detach behavior, including releases that predate this migration.
ALTER TABLE interfaces ADD COLUMN drain_until timestamptz;
