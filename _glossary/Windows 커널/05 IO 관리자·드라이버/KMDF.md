---
title: "KMDF"
ko: "커널 모드 드라이버 프레임워크"
kind: framework
aliases: ["Kernel-Mode Driver Framework"]
summary: "Kernel-Mode Driver Framework. WDM의 반복 작업(PnP, 전원, 큐)을 대신 처리해주는 드라이버 프레임워크. WDF의 커널 모드 쪽."
defined_in: "WDK · Wdf01000.sys"
related: ["[[WDM]]", "[[WDK]]", "[[IOCTL]]"]
status: draft
---

## 어떻게 쓰이나

- [[WDF]]는 상위 개념이고, KMDF와 [[UMDF]]는 각각 커널 모드와 사용자 모드용 프레임워크다.
- 객체 이름이 `WDF`로 시작한다: `WDFDRIVER`, `WDFDEVICE`, `WDFQUEUE`, `WDFREQUEST`. 함수는 `Wdf*`.
- IOCTL 처리는 큐 콜백 `EvtIoDeviceControl`에서 하고, 버퍼는 `WdfRequestRetrieveInputBuffer` 등으로 꺼낸다.
- 런타임은 `Wdf01000.sys`.

## 헷갈리는 점

- Echo 소스의 [[DriverEntry]]는 [[WdfDriverCreate]]를 호출한다. 바이너리를 읽을 때는 프레임워크 바인딩 코드와 샘플 작성자가 구현한 초기화를 구별한다.
- KMDF가 버퍼 길이 최소값 검사를 도와주지만, 내용 검증은 여전히 드라이버 몫이다.
