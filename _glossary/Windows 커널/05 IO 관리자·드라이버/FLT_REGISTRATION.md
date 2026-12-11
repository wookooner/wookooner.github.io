---
title: "FLT_REGISTRATION"
ko: "미니필터 등록 구조체"
kind: "struct"
aliases: []
summary: "처리할 작업, 컨텍스트, 인스턴스 및 언로드 콜백을 관리자에 설명한다."
defined_in: "파일 시스템 미니필터"
related: ["[[Minifilter]]"]
status: "draft"
---

## 어떻게 쓰이나

처리할 작업, 컨텍스트, 인스턴스 및 언로드 콜백을 관리자에 설명한다.

## 헷갈리는 점

동적으로 생기는 볼륨별 인스턴스 구조체와는 다르다.

## 확인 방법

[Registering the Minifilter Driver - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/registering-the-minifilter-driver)에서 `FLT_REGISTRATION` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fltkernel/ns-fltkernel-_flt_registration).
