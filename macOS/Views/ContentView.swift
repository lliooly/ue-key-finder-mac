import SwiftUI

struct ContentView: View {
    @State private var model = ScanModel()

    var body: some View {
        VStack(spacing: 16) {
            HStack(spacing: 16) {
                applicationIcon
                Menu {
                    ForEach(model.targets) { target in
                        Button(target.name) { model.select(target) }
                    }
                    if model.targets.isEmpty { Button("鸣潮") {}.disabled(true) }
                    Divider()
                    Button("选择应用…", action: model.chooseApp)
                } label: {
                    HStack {
                        Text(model.selected?.name ?? "请选择应用")
                        Spacer()
                    }
                }
                .menuStyle(.borderedButton)
                .controlSize(.large)
                .disabled(model.scanning)

                Button(model.scanning ? "扫描中…" : "扫描", action: model.scan)
                    .buttonStyle(.borderedProminent).controlSize(.large)
                    .keyboardShortcut(.return, modifiers: [])
                    .disabled(model.scanning || model.selected == nil)
            }

            TerminalView(log: model.log, scanning: model.scanning)

            if !model.rows.isEmpty {
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(model.rows) { row in
                            HStack(alignment: .center, spacing: 16) {
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(row.name).font(.system(size: 13, weight: .medium))
                                        .lineLimit(1).truncationMode(.middle).help(row.name)
                                    Text(row.guid).font(.system(size: 11, design: .monospaced))
                                        .foregroundStyle(.secondary).textSelection(.enabled)
                                    if !row.verified {
                                        Text("未验证候选").font(.caption).foregroundStyle(.orange)
                                    }
                                }
                                .frame(width: 275, alignment: .leading)
                                Text(row.key).font(.system(size: 11, design: .monospaced))
                                    .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                Button { model.copy(row.key) } label: {
                                    Image(systemName: "doc.on.doc")
                                }.buttonStyle(.borderless).help("复制密钥")
                            }
                            .padding(.horizontal, 14).padding(.vertical, 12)
                            Divider().padding(.horizontal, 14)
                        }
                    }
                }
                .background(.quaternary.opacity(0.25), in: RoundedRectangle(cornerRadius: 10))
                HStack {
                    Button("复制全部", action: model.copyAll)
                    Spacer()
                    Button("导出 FModel JSON…", action: model.exportFModel)
                        .disabled(!model.keys.contains { $0.verified != false })
                    Button("写入 FModel", action: model.writeFModel)
                        .disabled(!model.keys.contains { $0.verified != false })
                }
            } else {
                Spacer(minLength: 0)
            }
        }
        .padding(20)
        .padding(.top, 10)
        .frame(width: 700, height: 580)
    }

    private var applicationIcon: some View {
        Group {
            if let selected = model.selected {
                Image(nsImage: NSWorkspace.shared.icon(forFile: selected.url.path))
                    .resizable().interpolation(.high).scaledToFit()
            } else {
                RoundedRectangle(cornerRadius: 12)
                    .strokeBorder(.secondary.opacity(0.3), style: StrokeStyle(lineWidth: 1, dash: [4, 4]))
                    .overlay { Image(systemName: "app.dashed").font(.title2).foregroundStyle(.tertiary) }
            }
        }
        .frame(width: 56, height: 56)
    }
}

struct TerminalView: View {
    let log: String
    let scanning: Bool

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    Text(log.isEmpty ? "$ _" : log)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(Color(red: 0.65, green: 0.84, blue: 0.73))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    if scanning { Text("▍").foregroundStyle(.green) }
                    Color.clear.frame(height: 1).id("bottom")
                }.padding(14)
            }
            .onChange(of: log) { _, _ in proxy.scrollTo("bottom", anchor: .bottom) }
        }
        .frame(height: 156)
        .background(Color(red: 0.055, green: 0.065, blue: 0.075), in: RoundedRectangle(cornerRadius: 10))
    }
}
