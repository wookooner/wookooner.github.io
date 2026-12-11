---
title: "FltRegisterFilter"
ko: "미니필터 등록"
kind: "function"
aliases: []
summary: "드라이버가 제공한 등록 구조체를 Filter Manager와 연결하고 필터 핸들을 얻는다."
defined_in: "필터 관리자 API"
related: ["[[Minifilter]]"]
status: "draft"
---

## 어떻게 쓰이나

드라이버가 제공한 등록 구조체를 Filter Manager와 연결하고 필터 핸들을 얻는다.

## 헷갈리는 점

등록이 성공한 시점과 I/O 필터링을 시작하는 시점은 구분한다.

## 확인 방법

[Registering the Minifilter Driver - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/registering-the-minifilter-driver)에서 `FltRegisterFilter` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fltkernel/nf-fltkernel-fltregisterfilter).
