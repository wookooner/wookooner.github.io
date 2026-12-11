---
title: "DriverEntry"
ko: "드라이버 진입점"
kind: function
aliases: []
summary: "드라이버를 로드할 때 드라이버 전체의 초기화를 수행하는 루틴이다. PnP 장치별 초기화와 구별한다."
defined_in: "각 드라이버가 구현 (이름은 관례)"
related: ["[[DRIVER_OBJECT]]", "[[IoCreateDevice]]", "[[MajorFunction]]", "[[DriverUnload]]"]
status: draft
---

## 어떻게 쓰이나

- `NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath);`
- 레거시 WDM 제어 장치의 한 예: [[IoCreateDevice]] → [[IoCreateSymbolicLink]] → `DriverObject->MajorFunction[...]` 채우기 → `DriverObject->DriverUnload` 설정.
- [[System process|System 프로세스]] 문맥, `PASSIVE_LEVEL`에서 불린다.

## 헷갈리는 점

- 실패를 돌려주면 드라이버가 바로 내려가므로, 이미 만든 장치·링크를 정리하고 반환해야 한다.
- PE 진입점이 빌드 도구의 래퍼일 수 있다. `GsDriverEntry`는 드라이버 작성자가 구현한 함수의 별칭이 아니다.
- PnP 장치를 모두 여기서 만들지는 않는다. Echo는 여기서 [[WdfDriverCreate]]를 호출하고 장치별 생성은 [[EchoEvtDeviceAdd]]에서 시작한다. [Microsoft의 WDF 초기화 설명](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/driverentry-for-kmdf-drivers)
