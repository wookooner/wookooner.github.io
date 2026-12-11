---
title: "DEVICE_OBJECT"
ko: "장치 객체"
kind: struct
aliases: ["_DEVICE_OBJECT", "PDEVICE_OBJECT", "FILE_DEVICE_SECURE_OPEN"]
summary: "드라이버가 만든 장치 하나를 나타내는 커널 객체. I/O 요청(IRP)의 목적지다."
defined_in: "WDK 헤더 (wdm.h) · 공개 구조체"
related: ["[[IoCreateDevice]]", "[[DRIVER_OBJECT]]", "[[Device stack]]", "[[Symbolic link]]", "[[IRP]]", "[[DEVICE_OBJECT.DeviceExtension]]"]
status: draft
---

## 어떻게 쓰이나

- [[IoCreateDevice]]로 만든다. 이름은 보통 `\Device\<이름>`.
- 주요 필드: `DriverObject`(소속 드라이버), `Flags`(`DO_BUFFERED_IO`, `DO_DIRECT_IO` 등 읽기·쓰기 버퍼 방식), `DeviceExtension`(드라이버 전용 데이터), `AttachedDevice`([[Device stack|장치 스택]] 위쪽), `StackSize`.
- 사용자는 `CreateFile("\\.\이름")` → [[Symbolic link]] → 이 장치를 연다.

## 헷갈리는 점

- 장치에 걸린 보안 설명자가 "누가 이 장치를 열 수 있나"를 정한다. 기본값으로 만들면 일반 사용자도 열 수 있는 경우가 많다 → `IoCreateDeviceSecure` + SDDL로 제한.
- `FILE_DEVICE_SECURE_OPEN` 특성이 없으면 `\Device\이름\아무거나` 같은 하위 경로 열기에 장치 ACL이 적용되지 않을 수 있다.

## 확인 방법

- `!devobj <이름>`, `!devstack <주소>`, [[WinObj]]의 `\Device`
