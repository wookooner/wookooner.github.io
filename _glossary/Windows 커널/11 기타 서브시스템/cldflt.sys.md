---
title: "cldflt.sys"
ko: "클라우드 파일 미니필터"
kind: "file"
aliases: []
summary: "Windows 클라우드 파일 플랫폼에서 자리표시자 파일 등과 관련된 I/O를 지원한다."
defined_in: "Windows 파일·스토리지 스택"
related: ["[[File system driver]]"]
status: "draft"
---

## 어떻게 쓰이나

Windows 클라우드 파일 플랫폼에서 자리표시자 파일 등과 관련된 I/O를 지원한다.

## 헷갈리는 점

미니필터 하나이며 전체 Filter Manager의 구현 파일은 아니다.

## 확인 방법

수집 문헌 046번(「CVE-2021-31969: Underflowing in the Clouds」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/storage-driver-architecture).
