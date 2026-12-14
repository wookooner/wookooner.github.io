---
title: "IoAttachDeviceToDeviceStack"
ko: "장치 스택에 부착"
kind: "function"
aliases: []
summary: "원본 장치 객체를 지정한 대상의 장치 스택에 붙이고 바로 아래의 장치 객체를 반환한다."
defined_in: "WDM I/O 관리자"
related: ["[[IRP]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

원본 장치 객체를 지정한 대상의 장치 스택에 붙이고 바로 아래의 장치 객체를 반환한다.

## 헷갈리는 점

부착 전 알고 있던 대상과 부착 뒤의 바로 아래 객체가 항상 같지는 않다.

## 확인 방법

[DEVICE_OBJECT (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)에서 `IoAttachDeviceToDeviceStack` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioattachdevicetodevicestack).

## 공식 레퍼런스 (Microsoft Learn)

> The IoAttachDeviceToDeviceStack routine attaches the caller's device object to the highest device object in the chain and returns a pointer to the previously highest device object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SourceDevice` | in | Pointer to the caller-created device object. |  |
| `TargetDevice` | in | Pointer to another driver's device object, such as a pointer returned by a preceding call to IoGetDeviceObjectPointer. |  |

### 반환값

IoAttachDeviceToDeviceStack returns a pointer to the device object to which the SourceDevice was attached.

### 출처

- Microsoft Learn: [IoAttachDeviceToDeviceStack](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioattachdevicetodevicestack)
