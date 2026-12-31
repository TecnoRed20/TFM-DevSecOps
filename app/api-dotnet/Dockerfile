# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
FROM mcr.microsoft.com/dotnet/sdk:8.0.428-noble@sha256:3d5cad4bb76fd0130aefd6c629f7267c4aad40cccc86f7fbd1c81e277b58493b AS build
WORKDIR /src
COPY Directory.Packages.props Directory.Build.props NuGet.Config ./
COPY Api/Api.csproj Api/packages.lock.json Api/
RUN dotnet restore Api/Api.csproj --locked-mode
COPY Api/ Api/
RUN dotnet publish Api/Api.csproj --configuration Release --no-restore --output /app/publish -p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:8.0.34-noble-chiseled-extra@sha256:85063596009fe20db4108253acfff4edd36a60c343fec5d2fd6da53d4f1d9f5d
WORKDIR /app
ENV ASPNETCORE_HTTP_PORTS=5080
COPY --from=build /app/publish .
EXPOSE 5080
USER app
HEALTHCHECK --interval=15s --timeout=3s --retries=5 CMD ["dotnet", "/app/Api.dll", "--healthcheck"]
ENTRYPOINT ["dotnet", "/app/Api.dll"]
