---
title: "KMDF"
ko: "커널 모드 드라이버 프레임워크"
kind: framework
aliases: ["WDF", "UMDF", "Kernel-Mode Driver Framework", "Windows Driver Frameworks", "EvtIoDeviceControl"]
summary: "Kernel-Mode Driver Framework. WDM의 반복 작업(PnP, 전원, 큐)을 대신 처리해주는 드라이버 프레임워크. WDF의 커널 모드 쪽."
defined_in: "WDK · Wdf01000.sys"
related: ["[[WDM]]", "[[WDK]]", "[[IOCTL]]"]
status: draft
---

## 어떻게 쓰이나

- WDF(Windows Driver Frameworks) = KMDF(커널 모드) + UMDF(사용자 모드 드라이버).
- 객체 이름이 `WDF`로 시작한다: `WDFDRIVER`, `WDFDEVICE`, `WDFQUEUE`, `WDFREQUEST`. 함수는 `Wdf*`.
- IOCTL 처리는 큐 콜백 `EvtIoDeviceControl`에서 하고, 버퍼는 `WdfRequestRetrieveInputBuffer` 등으로 꺼낸다.
- 런타임은 `Wdf01000.sys`.

## 헷갈리는 점

- KMDF 드라이버를 리버싱하면 `DriverEntry`에 `MajorFunction` 대신 `WdfVersionBind`/`WdfDriverCreate` 호출이 보이고, 함수가 표(`WdfFunctions`)를 통해 간접 호출된다.
- KMDF가 버퍼 길이 최소값 검사를 도와주지만, 내용 검증은 여전히 드라이버 몫이다.
