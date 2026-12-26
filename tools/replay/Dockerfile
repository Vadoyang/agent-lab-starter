# 重放用的拋棄式 Wazuh：和正式環境同一個映像，多一個可以讓時鐘走得比較快的函式庫（libfaketime）。
# 沒有網路、不寫任何正式資料；用完就刪。
FROM debian:bookworm-slim AS ft
RUN apt-get update && apt-get install -y --no-install-recommends libfaketime && cp "$(find /usr/lib -name libfaketimeMT.so.1)" /libfaketimeMT.so.1
FROM wazuh/wazuh-manager:4.14.10
COPY --from=ft /libfaketimeMT.so.1 /opt/libfaketimeMT.so.1
COPY feed.py /opt/feed.py
ENTRYPOINT ["/var/ossec/framework/python/bin/python3", "-u", "/opt/feed.py"]
