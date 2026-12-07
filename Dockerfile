FROM mcr.microsoft.com/dotnet/sdk:11.0 AS build
WORKDIR /src

COPY src/p2p_core/p2p_core.csproj src/p2p_core/
COPY src/p2p_node/p2p_node.csproj src/p2p_node/
RUN dotnet restore src/p2p_node/p2p_node.csproj

COPY src/p2p_core/ src/p2p_core/
COPY src/p2p_node/ src/p2p_node/
RUN dotnet publish src/p2p_node/p2p_node.csproj -c Release -o /app/publish --no-restore

FROM mcr.microsoft.com/dotnet/runtime:11.0 AS runtime
WORKDIR /app
COPY --from=build /app/publish ./

ENTRYPOINT ["dotnet", "p2p_node.dll"]