---
title: "IRP_MJ_* 코드"
ko: "IRP 주 기능 코드"
kind: constant
aliases: ["IRP_MJ codes", "IRP_MJ_CREATE", "IRP_MJ_CLOSE", "IRP_MJ_READ", "IRP_MJ_WRITE", "IRP_MJ_CLEANUP", "IRP_MJ_PNP", "IRP_MJ_INTERNAL_DEVICE_CONTROL"]
summary: "IRP 종류를 나타내는 번호. MajorFunction 표의 인덱스다."
defined_in: "WDK 헤더 (wdm.h)"
related: ["[[MajorFunction]]", "[[IRP_MJ_DEVICE_CONTROL]]", "[[IRP]]"]
status: draft
---

## 자주 보는 코드

| 값 | 이름 | 사용자 모드에서 생기는 계기 |
|---|---|---|
| 0x00 | `IRP_MJ_CREATE` | `CreateFile` (장치 열기) |
| 0x02 | `IRP_MJ_CLOSE` | 마지막 핸들·참조가 사라질 때 |
| 0x03 | `IRP_MJ_READ` | `ReadFile` |
| 0x04 | `IRP_MJ_WRITE` | `WriteFile` |
| 0x0E | `IRP_MJ_DEVICE_CONTROL` | `DeviceIoControl` → [[IRP_MJ_DEVICE_CONTROL]] |
| 0x0F | `IRP_MJ_INTERNAL_DEVICE_CONTROL` | 커널 내부(드라이버끼리)만 |
| 0x12 | `IRP_MJ_CLEANUP` | 마지막 **핸들**이 닫힐 때 |
| 0x16 | `IRP_MJ_POWER` | 전원 상태 변경 |
| 0x1B | `IRP_MJ_PNP` | PnP (장치 시작·제거) |

## 헷갈리는 점

- `CLEANUP`(핸들이 모두 닫힘)과 `CLOSE`(참조까지 모두 사라짐)는 다르다. 정리 순서를 잘못 잡으면 [[Use-after-free]].
- 최대값은 `IRP_MJ_MAXIMUM_FUNCTION`(0x1B).
