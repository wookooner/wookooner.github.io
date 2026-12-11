---
title: "IoCreateDeviceSecure"
ko: "보안 설명자를 지정하는 장치 생성"
kind: "function"
aliases: ["WdmlibIoCreateDeviceSecure"]
summary: "접근을 제한하는 보안 설명자 정보를 제공해 이름 있는 장치 객체를 만들 때 쓰는 루틴이다."
defined_in: "NT 파일 서비스"
related: ["[[FILE_OBJECT]]"]
status: "draft"
---

## 어떻게 쓰이나

접근을 제한하는 보안 설명자 정보를 제공해 이름 있는 장치 객체를 만들 때 쓰는 루틴이다.

## 헷갈리는 점

장치 객체의 접근 제어와 이후 개별 I/O 요청에 대한 데이터 검증은 다른 일이다.

## 확인 방법

[Driver security checklist - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/driversecurity/driver-security-checklist)에서 `IoCreateDeviceSecure` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdmsec/nf-wdmsec-wdmlibiocreatedevicesecure).
