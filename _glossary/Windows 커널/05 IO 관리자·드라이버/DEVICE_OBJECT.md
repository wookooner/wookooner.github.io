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

## 공식 레퍼런스 (Microsoft Learn)

> Learn more about the DEVICE_OBJECT structure.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

### 필드

- [[DEVICE_OBJECT.Type|Type]] — 객체 유형
- [[DEVICE_OBJECT.Size|Size]] — 장치 객체 크기
- [[DEVICE_OBJECT.ReferenceCount|ReferenceCount]] — 참조 횟수
- [[DEVICE_OBJECT.DriverObject|DriverObject]]
- [[DEVICE_OBJECT.NextDevice|NextDevice]]
- [[DEVICE_OBJECT.AttachedDevice|AttachedDevice]]
- [[DEVICE_OBJECT.CurrentIrp|CurrentIrp]] — 현재 IRP
- [[DEVICE_OBJECT.Timer|Timer]] — 타이머 객체
- [[DEVICE_OBJECT.Flags|Flags]] — 장치 객체 플래그
- [[DEVICE_OBJECT.Characteristics|Characteristics]]
- [[DEVICE_OBJECT.Vpb|Vpb]]
- [[DEVICE_OBJECT.DeviceExtension|DeviceExtension]]
- [[DEVICE_OBJECT.DeviceType|DeviceType]]
- [[DEVICE_OBJECT.StackSize|StackSize]]
- [[DEVICE_OBJECT.Queue|Queue]] — I/O 관리자 큐
- [[DEVICE_OBJECT.Queue.ListEntry|Queue.ListEntry]] — 리스트 엔트리
- [[DEVICE_OBJECT.Queue.Wcb|Queue.Wcb]] — WCB
- [[DEVICE_OBJECT.AlignmentRequirement|AlignmentRequirement]]
- [[DEVICE_OBJECT.DeviceQueue|DeviceQueue]] — 장치 큐 객체
- [[DEVICE_OBJECT.Dpc|Dpc]] — DPC 객체
- [[DEVICE_OBJECT.ActiveThreadCount|ActiveThreadCount]] — 향후 사용 예약
- [[DEVICE_OBJECT.SecurityDescriptor|SecurityDescriptor]] — 보안 설명자
- [[DEVICE_OBJECT.DeviceLock|DeviceLock]] — 장치 잠금 이벤트
- [[DEVICE_OBJECT.SectorSize|SectorSize]]
- [[DEVICE_OBJECT.Spare1|Spare1]] — 시스템 예약
- [[DEVICE_OBJECT.DeviceObjectExtension|DeviceObjectExtension]] — 장치 객체 확장
- [[DEVICE_OBJECT.Reserved|Reserved]] — 시스템 예약

### 출처

- Microsoft Learn: [DEVICE_OBJECT](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)
