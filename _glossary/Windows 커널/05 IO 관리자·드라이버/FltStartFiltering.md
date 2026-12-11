---
title: "FltStartFiltering"
ko: "미니필터 동작 시작"
kind: "function"
aliases: []
summary: "등록한 미니필터가 필터링에 참여할 준비를 마쳤음을 관리자에 알린다."
defined_in: "필터 관리자 API"
related: ["[[Minifilter]]"]
status: "draft"
---

## 어떻게 쓰이나

등록한 미니필터가 필터링에 참여할 준비를 마쳤음을 관리자에 알린다.

## 헷갈리는 점

이 호출 시점부터 콜백이 실행될 수 있으므로 필요한 초기화가 먼저 끝나야 한다.

## 확인 방법

[Registering the Minifilter Driver - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/registering-the-minifilter-driver)에서 `FltStartFiltering` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fltkernel/nf-fltkernel-fltstartfiltering).
