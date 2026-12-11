---
title: "IoAttachDeviceToDeviceStack"
ko: "장치 스택에 부착"
kind: "function"
aliases: []
summary: "원본 장치 객체를 지정한 대상의 장치 스택에 붙이고 바로 아래의 장치 객체를 반환한다."
defined_in: "WDM I/O 관리자"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

원본 장치 객체를 지정한 대상의 장치 스택에 붙이고 바로 아래의 장치 객체를 반환한다.

## 헷갈리는 점

부착 전 알고 있던 대상과 부착 뒤의 바로 아래 객체가 항상 같지는 않다.

## 확인 방법

[DEVICE_OBJECT (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_device_object)에서 `IoAttachDeviceToDeviceStack` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioattachdevicetodevicestack).
