import Foundation
import PDFKit

// Independent macOS reader for the actual PDF bytes emitted by Chromium.
guard CommandLine.arguments.count == 2,
      let document = PDFDocument(url: URL(fileURLWithPath: CommandLine.arguments[1])),
      document.pageCount > 0,
      let text = document.string else {
    FileHandle.standardError.write(Data("No readable PDF pages\n".utf8))
    exit(1)
}
print("Pages \(document.pageCount)")
print(text)
