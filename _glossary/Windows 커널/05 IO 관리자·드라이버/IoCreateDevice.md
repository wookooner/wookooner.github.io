---
title: "IoCreateDevice"
ko: "장치 객체 만들기"
kind: function
aliases: []
summary: "드라이버가 장치 객체(DEVICE_OBJECT)를 만드는 함수. 보통 DriverEntry에서 부른다."
defined_in: "ntoskrnl.exe · 익스포트 (wdm.h)"
related: ["[[DEVICE_OBJECT]]", "[[IoCreateSymbolicLink]]", "[[DriverEntry]]", "[[IoCreateDeviceSecure]]"]
status: draft
---

## 어떻게 쓰이나

- `IoCreateDevice(DriverObject, 확장크기, &DeviceName, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &DeviceObject);`
- 이름(`\Device\X`)을 주면 [[Object namespace]]에 등록된다. 사용자 모드에 보이려면 [[IoCreateSymbolicLink]]도 필요.
- 여섯 번째 인자 `Exclusive`가 TRUE면 동시에 한 핸들만 열 수 있다.

## 헷갈리는 점

- 기본 보안 설명자는 꽤 열려 있다. 관리자만 열게 하려면 `IoCreateDeviceSecure`(SDDL 지정)를 쓰거나 INF로 ACL을 건다.
- `FILE_DEVICE_SECURE_OPEN`을 빠뜨리면 장치 하위 경로 열기에 ACL 검사가 적용되지 않을 수 있다. → [[DEVICE_OBJECT]]
