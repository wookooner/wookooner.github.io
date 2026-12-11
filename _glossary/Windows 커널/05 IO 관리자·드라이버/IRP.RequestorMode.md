---
title: "IRP.RequestorMode"
ko: "I/O 요청자 모드"
kind: "field"
aliases: ["Irp->RequestorMode", "RequestorMode"]
summary: "이 I/O 요청을 시작한 쪽의 접근 모드를 나타낸다."
defined_in: "IRP 구조체의 멤버"
related: ["[[IRP]]", "[[KPROCESSOR_MODE]]", "[[PreviousMode]]"]
status: "draft"
autolink: false
---

## 어떻게 쓰이나

요청을 전달받은 드라이버가 IRP에서 읽는 값이다. 작업을 나중에 다른 스레드가 이어서 수행하더라도, 그 스레드의 이전 모드를 조회한 값이 요청에 기록된 모드와 같다고 전제하지 않는다.

## 헷갈리는 점

현재 콜백의 실행 모드나 KTHREAD.PreviousMode와 같은 저장 위치가 아니다.

## 확인 방법

[_IRP (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)에서 구성원 표의 `RequestorMode` 표기를 확인한다.
