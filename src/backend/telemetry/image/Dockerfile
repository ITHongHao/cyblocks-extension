# CyBlocks telemetry helper (tag and base pinned in ../images.json): tcpdump for the per-bridge
# packet capture, tshark for the normalizer, coreutils for `date +%s%N` (busybox date has no %N).
ARG BASE=alpine:3.20
FROM ${BASE}
RUN apk add --no-cache tcpdump tshark coreutils
