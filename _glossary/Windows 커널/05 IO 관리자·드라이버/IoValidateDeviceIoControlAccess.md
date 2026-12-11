---
title: "IoValidateDeviceIoControlAccess"
ko: "장치 제어 접근 권한 확인"
kind: "function"
aliases: []
summary: "IRP에 대해 특정 장치 제어 요청을 처리하는 데 필요한 접근 권한을 확인한다."
defined_in: "WDM I/O 관리자"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

IRP에 대해 특정 장치 제어 요청을 처리하는 데 필요한 접근 권한을 확인한다.

## 헷갈리는 점

권한 검사와 입력 데이터 내용 검증은 별개다.

## 확인 방법

[Driver security checklist - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/driversecurity/driver-security-checklist)에서 `IoValidateDeviceIoControlAccess` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iovalidatedeviceiocontrolaccess).
