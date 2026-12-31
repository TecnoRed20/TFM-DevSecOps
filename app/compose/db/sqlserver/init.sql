-- Base de datos y usuario de aplicacion con permisos limitados a ella (idempotente).
IF DB_ID('tfm') IS NULL CREATE DATABASE tfm;
GO
IF SUSER_ID('tfm_app') IS NULL CREATE LOGIN tfm_app WITH PASSWORD = '$(APP_PASSWORD)';
GO
USE tfm;
GO
IF USER_ID('tfm_app') IS NULL CREATE USER tfm_app FOR LOGIN tfm_app;
ALTER ROLE db_datareader ADD MEMBER tfm_app;
ALTER ROLE db_datawriter ADD MEMBER tfm_app;
ALTER ROLE db_ddladmin ADD MEMBER tfm_app;
GO