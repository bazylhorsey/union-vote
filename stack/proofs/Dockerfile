FROM nixos/nix:latest
RUN nix-env -f https://channels.nixos.org/nixos-unstable/nixexprs.tar.xz -iA proverif
COPY *.pv run.sh /p/
CMD ["sh", "/p/run.sh"]
