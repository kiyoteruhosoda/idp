-- Rollback of 0076. Applications that required registered devices go back to admitting any device.
ALTER TABLE applications
    DROP COLUMN registered_device_required;
