---
title: "SMB"
ko: "서버 메시지 블록 프로토콜"
kind: "concept"
aliases: ["Server Message Block"]
summary: "네트워크에서 파일 공유 등의 요청과 응답을 교환하는 프로토콜이다."
defined_in: "Windows 파일·네트워크 경로"
related: ["[[File system driver]]"]
status: "draft"
---

## 어떻게 쓰이나

네트워크에서 파일 공유 등의 요청과 응답을 교환하는 프로토콜이다.

## 헷갈리는 점

클라이언트 리디렉터·서버 드라이버는 구현 구성요소이며 프로토콜과 동일하지 않다.

## 확인 방법

수집 문헌 001번(「Windows Kernel Logic Bug Class: Access Mode Mismatch in IO Manager」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/storage-driver-architecture).
