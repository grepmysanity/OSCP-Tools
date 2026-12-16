-- CC0 original read-only context collector. UNEXECUTED here.
-- SQL Server only: an explicitly authorized owned teaching instance/database.
-- Metadata visibility is permission-dependent; an absent row is not absent capability.
SELECT @@VERSION AS engine_version, ORIGINAL_LOGIN() AS original_login,
       SUSER_SNAME() AS effective_login, USER_NAME() AS database_user, DB_NAME() AS database_name;
SELECT permission_name FROM sys.fn_my_permissions(NULL, 'SERVER') ORDER BY permission_name;
SELECT permission_name FROM sys.fn_my_permissions(NULL, 'DATABASE') ORDER BY permission_name;
SELECT name, type_desc FROM sys.database_principals
 WHERE name IN (N'TeachingReader', N'TeachingMarker') ORDER BY name;
SELECT name, is_linked, is_data_access_enabled, is_rpc_out_enabled
 FROM sys.servers ORDER BY name;
SELECT name, value_in_use FROM sys.configurations
 WHERE name IN (N'clr enabled', N'clr strict security') ORDER BY name;
SELECT name, permission_set_desc FROM sys.assemblies WHERE is_user_defined = 1 ORDER BY name;
-- No EXECUTE AS, remote query/RPC, assembly load, configuration change or OS command.
-- A separate authorized fixture must prove each exact operation and retain REVERT/restore.
