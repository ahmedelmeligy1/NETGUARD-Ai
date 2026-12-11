# NetGuard AI - container image.
#
# Build:  docker build -t netguard-ai .
# Run:    docker run --rm -p 5080:5080 -v netguard-data:/data netguard-ai
#
# nmap is installed inside the image, because the scan engine calls the binary directly.
# The database is SQLite on a volume: nothing else is needed to start.

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY . .
RUN dotnet publish src/NetGuard.Web/NetGuard.Web.csproj -c Release -o /app/publish

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
# nmap for the scan engine, ca-certificates for the NVD HTTPS calls.
RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=build /app/publish .

ENV ASPNETCORE_URLS=http://0.0.0.0:5080 \
    Database__Provider=Sqlite \
    Database__SqlitePath=/data/netguard.db \
    Scan__NmapPath=/usr/bin/nmap \
    DOTNET_RUNNING_IN_CONTAINER=true

# The SQLite file lives here, so the scan history survives a container restart.
VOLUME ["/data"]
EXPOSE 5080

ENTRYPOINT ["dotnet", "NetGuard.Web.dll"]
