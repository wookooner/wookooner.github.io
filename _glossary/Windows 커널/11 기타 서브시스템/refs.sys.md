---
title: "refs.sys"
ko: "ReFS 파일 시스템 드라이버"
kind: "file"
aliases: []
summary: "Resilient File System 형식의 볼륨을 처리하는 Windows 시스템 드라이버다."
defined_in: "Windows 파일·스토리지 스택"
related: ["[[File system driver]]"]
status: "draft"
---

## 어떻게 쓰이나

Resilient File System 형식의 볼륨을 처리하는 Windows 시스템 드라이버다.

## 헷갈리는 점

파일이 존재한다는 사실과 현재 ReFS 볼륨이 탑재됐다는 사실은 다르다.

## 확인 방법

수집한 「Windows 구성 요소별 파일 색인」의 `refs.sys` 표기와 대조한다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/storage-driver-architecture).
