---
title: "IoCompletion"
ko: "IRP 완료 루틴"
kind: "function"
decl: driver_impl
aliases: []
summary: "하위 드라이버의 처리가 끝나 IRP가 되돌아오는 경로에서 상위 드라이버가 후속 처리를 한다."
defined_in: "드라이버가 구현 · 함수 형식 IO_COMPLETION_ROUTINE (wdm.h)"
related: ["[[IO_COMPLETION_ROUTINE]]", "[[IRP]]"]
status: "draft"
edges: ["함수 형식 [[IO_COMPLETION_ROUTINE]]"]
---

## 어떻게 쓰이나

하위 드라이버의 처리가 끝나 IRP가 되돌아오는 경로에서 상위 드라이버가 후속 처리를 한다.

## 헷갈리는 점

완료 루틴은 IoCompleteRequest 함수 자체가 아니다.

## 확인 방법

[_IRP (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)에서 `IoCompletion` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nc-wdm-io_completion_routine).
