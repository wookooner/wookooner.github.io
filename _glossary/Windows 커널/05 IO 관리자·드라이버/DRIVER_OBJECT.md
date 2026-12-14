---
title: "DRIVER_OBJECT"
ko: "드라이버 객체"
kind: struct
aliases: ["_DRIVER_OBJECT", "PDRIVER_OBJECT"]
summary: "로드된 드라이버 하나를 나타내는 커널 객체. 디스패치 루틴 표(MajorFunction)와 장치 목록을 가진다."
defined_in: "WDK 헤더 (wdm.h) · 공개 구조체"
related: ["[[DriverEntry]]", "[[MajorFunction]]", "[[DEVICE_OBJECT]]", "[[DriverUnload]]"]
status: draft
---

## 어떻게 쓰이나

- [[DriverEntry]]의 첫 인자로 받는다. 이름은 `\Driver\<서비스이름>`.
- 주요 필드: `MajorFunction[]`([[MajorFunction]]), `DriverUnload`([[DriverUnload]]), `DeviceObject`(이 드라이버가 만든 [[DEVICE_OBJECT]] 목록 머리), `DriverStart`/`DriverSize`(이미지 범위).
- `FastIoDispatch`(빠른 I/O 경로)도 있다.

## 헷갈리는 점

- 드라이버 하나 = DRIVER_OBJECT 하나, 장치는 여러 개일 수 있다.
- 공개 구조체라 필드 정의가 `wdm.h`에 있다([[EPROCESS|_EPROCESS]]와 다름).

## 확인 방법

- `!drvobj \Driver\<이름> 2` (MajorFunction 표까지)

## 공식 레퍼런스 (Microsoft Learn)

> Each driver object represents the image of a loaded kernel-mode driver.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

### 필드

- [[DRIVER_OBJECT.Type|Type]] — 객체 유형 식별자
- [[DRIVER_OBJECT.Size|Size]] — 드라이버 객체 크기
- [[DRIVER_OBJECT.DeviceObject|DeviceObject]] — 첫 번째 장치 객체
- [[DRIVER_OBJECT.Flags|Flags]] — 드라이버 플래그
- [[DRIVER_OBJECT.DriverStart|DriverStart]] — 드라이버 시작 주소
- [[DRIVER_OBJECT.DriverSize|DriverSize]] — 드라이버 이미지 크기
- [[DRIVER_OBJECT.DriverSection|DriverSection]] — 드라이버 섹션 객체
- [[DRIVER_OBJECT.DriverExtension|DriverExtension]] — 드라이버 확장
- [[DRIVER_OBJECT.DriverName|DriverName]] — 드라이버 이름
- [[DRIVER_OBJECT.HardwareDatabase|HardwareDatabase]] — 하드웨어 DB 경로
- [[FastIoDispatch|FastIoDispatch]]
- [[DRIVER_OBJECT.DriverInit|DriverInit]] — DriverEntry 진입점
- [[DRIVER_OBJECT.DriverStartIo|DriverStartIo]] — StartIo 진입점
- [[DriverUnload|DriverUnload]]
- [[MajorFunction|MajorFunction]]

### 출처

- Microsoft Learn: [DRIVER_OBJECT](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_driver_object)
