---
title: "msfs.sys"
ko: "메일슬롯 파일 시스템 드라이버"
kind: "file"
aliases: []
summary: "Windows 메일슬롯 메시지 통신을 파일 시스템 인터페이스로 제공한다."
defined_in: "Windows 파일·스토리지 스택"
related: ["[[File system driver]]"]
status: "draft"
---

## 어떻게 쓰이나

Windows 메일슬롯 메시지 통신을 파일 시스템 인터페이스로 제공한다.

## 헷갈리는 점

명명된 파이프를 담당하는 NPFS와 다른 IPC 구성요소다.

## 확인 방법

수집한 「Windows 구성 요소별 파일 색인」의 `msfs.sys` 표기와 대조한다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/storage-driver-architecture).
