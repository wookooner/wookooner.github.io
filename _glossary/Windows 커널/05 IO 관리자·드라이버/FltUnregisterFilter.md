---
title: "FltUnregisterFilter"
ko: "미니필터 등록 해제"
kind: "function"
aliases: []
summary: "필터 관리자에 등록했던 필터의 연결을 해제하고 관련 정리 절차를 진행한다."
defined_in: "필터 관리자 API"
related: ["[[Minifilter]]"]
status: "draft"
---

## 어떻게 쓰이나

필터 관리자에 등록했던 필터의 연결을 해제하고 관련 정리 절차를 진행한다.

## 헷갈리는 점

볼륨 하나에서 인스턴스 하나만 분리하는 작업과 범위가 다르다.

## 확인 방법

[Registering the Minifilter Driver - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/registering-the-minifilter-driver)에서 `FltUnregisterFilter` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fltkernel/nf-fltkernel-fltunregisterfilter).
