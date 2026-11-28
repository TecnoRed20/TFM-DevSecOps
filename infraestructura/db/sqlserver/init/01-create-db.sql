-- =========================================================================
-- TFM DevSecOps — bootstrap de base de datos SQL Server
-- =========================================================================
-- Crea la BD `tfm` (idempotente). Las tablas las gestiona EF Core (migraciones).
USE master;
GO

IF DB_ID('tfm') IS NULL
BEGIN
    CREATE DATABASE tfm
        COLLATE Latin1_General_100_CI_AS_SC_UTF8;
END
GO

ALTER DATABASE tfm SET RECOVERY SIMPLE;
ALTER DATABASE tfm SET AUTO_UPDATE_STATISTICS ON;
GO
