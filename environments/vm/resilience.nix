# Dedicated offline 3-layer resilience guest (veil-tell + veil-warden + veil-keeper AppArmor).
# Pure-Rust execution path: no Python runtime is installed or invoked in this guest.
{
  nixpkgs,
  hostUid,
  arenaFor,
  tellBin ? null,
  wardenInputs ? null,
  guestSystem ? "aarch64-linux",
}:
assert builtins.isInt hostUid && hostUid > 0;
assert guestSystem == "aarch64-linux" || guestSystem == "x86_64-linux";
let
  pkgs = import nixpkgs { system = guestSystem; };
  lib = nixpkgs.lib;
  arenaPkg = arenaFor pkgs;
  tellPkg =
    if tellBin == null then
      null
    else
      pkgs.stdenv.mkDerivation {
        pname = "arena-tell-cli";
        version = "0.7.0";
        src = builtins.path { path = tellBin; name = "arena-tell-input"; };
        dontUnpack = true;
        nativeBuildInputs = [ pkgs.autoPatchelfHook ];
        buildInputs = [ pkgs.stdenv.cc.cc.lib ];
        installPhase = ''
          mkdir -p $out/bin
          cp "$src" $out/bin/veil-tell
          chmod 755 $out/bin/veil-tell
        '';
      };
  wardenDir =
    if wardenInputs == null then
      null
    else
      builtins.path { path = wardenInputs; name = "arena-warden-resilience-inputs"; };
  wardenCli =
    if wardenDir == null then
      null
    else
      pkgs.stdenv.mkDerivation {
        pname = "arena-warden-cli";
        version = "0.1.0";
        src = wardenDir;
        dontUnpack = true;
        nativeBuildInputs = [ pkgs.autoPatchelfHook ];
        buildInputs = [ pkgs.stdenv.cc.cc.lib pkgs.openssl ];
        installPhase = ''
          mkdir -p $out/bin
          cp $src/veil-warden $out/bin/veil-warden
          chmod 755 $out/bin/veil-warden
        '';
      };
  kernelFile = if guestSystem == "aarch64-linux" then "Image" else "bzImage";
  system = lib.nixosSystem {
    system = guestSystem;
    modules = [
      ({ modulesPath, ... }: {
        imports = [ (modulesPath + "/virtualisation/qemu-vm.nix") ];
        system.stateVersion = "26.05";
        networking.hostName = "veil-warden-sandbox";
        networking.useDHCP = false;
        services.openssh.enable = false;
        nix.enable = false;
        security.apparmor.enable = true;
        boot.kernelPackages = pkgs.linuxPackages_6_12;
        boot.kernelParams = [ "arena.resilience=1" ];
        boot.initrd.availableKernelModules = [
          "virtio_blk"
          "virtio_pci"
          "9p"
          "9pnet_virtio"
          "erofs"
        ];
        virtualisation = {
          diskImage = null;
          graphics = false;
          memorySize = 4096;
          cores = 4;
          useNixStoreImage = true;
          mountHostNixStore = false;
          writableStore = false;
          useHostCerts = false;
          sharedDirectories = lib.mkForce {
            out = {
              source = "$ARENA_VM_OUT";
              target = "/out";
              writable = true;
            };
          };
          qemu.networkingOptions = lib.mkForce [ "-nic none" ];
        };
        virtualisation.fileSystems."/out" = {
          fsType = lib.mkForce "9p";
          options = lib.mkForce [
            "trans=virtio"
            "version=9p2000.L"
            "msize=1048576"
            "rw"
            "x-systemd.requires=modprobe@9pnet_virtio.service"
          ];
        };
        systemd.slices.warden = {
          description = "Arena resilience parent slice";
        };
        systemd.slices.warden-test = {
          description = "Arena resilience synthetic worker slice";
        };
        environment.systemPackages =
          [
            arenaPkg
            pkgs.apparmor-bin-utils
            pkgs.apparmor-parser
            pkgs.bubblewrap
            pkgs.bpftools
            pkgs.iproute2
            pkgs.coreutils
            pkgs.util-linux
          ]
          ++ lib.optional (tellPkg != null) tellPkg
          ++ lib.optional (wardenCli != null) wardenCli;
        systemd.services.arena-resilience = {
          wantedBy = [ "multi-user.target" ];
          after = [
            "out.mount"
            "apparmor.service"
            "warden-test.slice"
          ];
          requires = [
            "out.mount"
            "apparmor.service"
            "warden-test.slice"
          ];
          path =
            [
              arenaPkg
              pkgs.apparmor-bin-utils
              pkgs.apparmor-parser
              pkgs.bubblewrap
              pkgs.bpftools
              pkgs.systemd
              pkgs.coreutils
              pkgs.iproute2
              pkgs.util-linux
            ]
            ++ lib.optional (tellPkg != null) tellPkg
            ++ lib.optional (wardenCli != null) wardenCli;
          serviceConfig = {
            Type = "oneshot";
            User = "root";
            RuntimeMaxSec = 300;
            TimeoutStartSec = 300;
            TimeoutStopSec = 15;
            KillMode = "control-group";
          };
          script = ''
            cat /proc/sys/kernel/random/boot_id > /out/guest-boot-id.txt
            modes="baseline-unprotected,linux-keeper"
            extra_args=""
            ${lib.optionalString (tellPkg != null) ''
              modes="$modes,tell-isolated,linux-tell-keeper"
              extra_args="$extra_args --tell-bin ${tellPkg}/bin/veil-tell"
            ''}
            ${lib.optionalString (wardenCli != null) ''
              modes="$modes,linux-warden,linux-warden-keeper"
              extra_args="$extra_args --warden-bin ${wardenCli}/bin/veil-warden --warden-object ${wardenDir}/veil-warden-ebpf"
            ''}
            ${lib.optionalString (tellPkg != null && wardenCli != null) ''
              modes="$modes,linux-tell-warden,linux-stack"
            ''}
            # shellcheck disable=SC2086
            ${arenaPkg}/bin/veil-arena-resilience run-matrix \
              --out /out/matrix \
              --iterations 2 \
              --modes "$modes" \
              --faults none,s1,s2-sigterm,s2-sigkill,s2-sigstop,s3-cpu,s3-io,s3-delay:120 \
              $extra_args
          '';
          postStop = ''printf '%s\n' "$SERVICE_RESULT" > /out/service-result.txt'';
          unitConfig.OnSuccess = "arena-poweroff.service";
          unitConfig.OnFailure = "arena-poweroff.service";
        };
        systemd.services.arena-poweroff = {
          serviceConfig.Type = "oneshot";
          script = "${pkgs.systemd}/bin/systemctl poweroff";
        };
      })
    ];
  };
  cfg = system.config;
  closure = pkgs.closureInfo { rootPaths = [ cfg.system.build.toplevel ]; };
in
pkgs.runCommand "arena-resilience-bundle" { } (
  ''
    mkdir -p $out
  ''
  + import (nixpkgs + "/nixos/lib/erofs-store-image.nix") {
    hostPkgs = pkgs;
    storePaths = "${closure}/store-paths";
    label = "nix-store";
    destination = "$out/store.img";
  }
  + ''
    cp ${cfg.system.build.kernel}/${cfg.system.boot.loader.kernelFile} $out/${kernelFile}
    cp ${cfg.system.build.initialRamdisk}/${cfg.system.boot.loader.initrdFile} $out/initrd
    cp ${cfg.system.build.toplevel}/kernel-params $out/kernel-params
    printf '%s\n' '${cfg.system.build.toplevel}' > $out/toplevel
    cd $out
    sha256sum store.img ${kernelFile} initrd kernel-params toplevel > SHA256SUMS
  ''
)
