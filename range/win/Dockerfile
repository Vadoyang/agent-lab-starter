# 跑 Windows 虛擬機的容器：QEMU/KVM。安裝階段可以上網（下載更新與啟用），執行階段只在企業靶場裡。
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      qemu-system-x86 qemu-utils ovmf ipxe-qemu genisoimage netpbm iproute2 nftables python3 curl ca-certificates tini util-linux \
 && rm -rf /var/lib/apt/lists/*
COPY . /win/
ENTRYPOINT ["/usr/bin/tini", "--", "python3", "-u", "/win/vm.py"]
