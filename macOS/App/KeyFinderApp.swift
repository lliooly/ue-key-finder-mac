import SwiftUI

@main
struct KeyFinderApp: App {
    var body: some Scene {
        WindowGroup("") {
            ContentView()
        }
        .windowStyle(.hiddenTitleBar)
        .windowResizability(.contentSize)
        .defaultPosition(.center)
        .commands { CommandGroup(replacing: .newItem) {} }
    }
}
