---
title: "IRP_MJ_DEVICE_CONTROL"
ko: "장치 제어 IRP"
kind: constant
aliases: ["IRP_MJ_DEVICE_CONTROL"]
summary: "DeviceIoControl 호출이 만드는 IRP 종류(0x0E). 드라이버 IOCTL 처리기가 받는다."
defined_in: "WDK 헤더 (wdm.h) · 값 0x0E"
related: ["[[IOCTL]]", "[[DeviceIoControl]]", "[[MajorFunction]]", "[[IRP_MJ codes]]"]
status: draft
---

## 어떻게 쓰이나

- 사용자 [[DeviceIoControl]] → IRP_MJ_DEVICE_CONTROL IRP → `MajorFunction[0x0E]` 루틴.
- 처리기는 보통 `switch (IoControlCode)`로 [[IOCTL]]마다 분기한다.
- 드라이버 공격 표면 분석은 이 루틴의 각 IOCTL 분기를 하나씩 보는 일이다.

## 헷갈리는 점

- `IRP_MJ_INTERNAL_DEVICE_CONTROL`(0x0F)은 커널끼리만 쓰이고 사용자 모드에서 직접 보낼 수 없다.
