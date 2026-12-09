---
title: "CTL_CODE"
ko: "IOCTL 코드 생성 매크로"
kind: constant
aliases: ["FILE_ANY_ACCESS", "FILE_DEVICE_UNKNOWN"]
summary: "IOCTL 코드를 만드는 매크로. 장치 종류, 기능 번호, 버퍼 전달 방식, 요구 권한을 32비트에 묶는다."
defined_in: "WDK 헤더 (devioctl.h / wdm.h)"
related: ["[[IOCTL]]", "[[Transfer type]]"]
status: draft
---

## 어떻게 쓰이나

- `#define CTL_CODE(DeviceType, Function, Method, Access) (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))`
- 예: `CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)` = `0x222000`.
- Function 0x800 이상은 서드파티용 범위.
- 코드를 거꾸로 풀면: 하위 2비트 = [[Transfer type|Method]], 14~15비트 = Access, 2~13비트 = Function, 16~31비트 = DeviceType.

## 헷갈리는 점

- 리버싱에서 `0x222003` 같은 숫자를 보면 하위 2비트(3)로 `METHOD_NEITHER`임을 바로 알 수 있다 → [[Type3InputBuffer]] 주의.
- Access 값: `FILE_ANY_ACCESS`(0), `FILE_READ_ACCESS`(1), `FILE_WRITE_ACCESS`(2).
