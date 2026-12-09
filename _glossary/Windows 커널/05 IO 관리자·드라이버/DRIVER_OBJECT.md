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
