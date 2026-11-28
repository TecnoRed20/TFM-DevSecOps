# syntax=docker/dockerfile:1.7
# =========================================================================
# api-dotnet — multi-stage + Microsoft chiseled distroless runtime
# =========================================================================
# ---- build ---------------------------------------------------------------
FROM mcr.microsoft.com/dotnet/sdk:8.0.425-jammy AS build
ARG BUILD_CONFIGURATION=Release
WORKDIR /src

# Restore primero (capa cacheable)
COPY Directory.Packages.props Directory.Build.props NuGet.Config ./
COPY Api/Api.csproj Api/packages.lock.json Api/
RUN --mount=type=cache,target=/root/.nuget/packages \
    dotnet restore Api/Api.csproj --locked-mode

# Copia el resto y publica
COPY . .
RUN --mount=type=cache,target=/root/.nuget/packages \
    dotnet publish Api/Api.csproj -c ${BUILD_CONFIGURATION} -o /app/publish \
      --no-restore /p:UseAppHost=false

# ---- runtime (distroless) ------------------------------------------------
FROM mcr.microsoft.com/dotnet/aspnet:8.0.31-jammy-chiseled-extra AS runtime
WORKDIR /app
ENV DOTNET_RUNNING_IN_CONTAINER=true \
    DOTNET_GENERATE_ASPNET_CERTIFICATE=false \
    ASPNETCORE_URLS=http://+:5080 \
    ASPNETCORE_HTTP_PORTS=5080
EXPOSE 5080
COPY --from=build /app/publish .
# Imagen chiseled ya corre como usuario `app` (UID 1654) no-root.
HEALTHCHECK --interval=15s --timeout=3s --retries=5 \
  CMD ["dotnet","/app/Api.dll","--healthcheck"]
ENTRYPOINT ["dotnet","/app/Api.dll"]
