package com.lauriewired.handlers.set;

import com.lauriewired.handlers.Handler;
import com.sun.net.httpserver.HttpExchange;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.Structure;
import ghidra.program.model.listing.Program;

import javax.swing.SwingUtilities;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;

import static com.lauriewired.util.ParseUtils.*;
import ghidra.program.model.data.CategoryPath;
import static ghidra.program.util.GhidraProgramUtilities.getCurrentProgram;

/**
 * Handler for resizing an existing structure in Ghidra.
 * This handler processes requests to change the size of a specified structure,
 * which is useful when initial size estimates from malloc analysis prove inaccurate.
 */
public final class ResizeStruct extends Handler {
	/**
	 * Constructs a new ResizeStruct handler.
	 *
	 * @param tool the PluginTool instance to use for program operations
	 */
	public ResizeStruct(PluginTool tool) {
		super(tool, "/resize_struct");
	}

	/**
	 * Handles HTTP requests to resize a structure.
	 * Expects POST parameters: struct_name (required), new_size (required).
	 *
	 * @param exchange the HttpExchange object containing the request
	 * @throws IOException if an I/O error occurs
	 */
	@Override
	public void handle(HttpExchange exchange) throws IOException {
		Map<String, String> params = parsePostParams(exchange);
		String structName = params.get("struct_name");
		String newSizeStr = params.get("new_size");

		
		if (structName == null || newSizeStr == null) {
			sendResponse(exchange, "struct_name and new_size are required");
			return;
		}
		
		try {
			int newSize = Integer.parseInt(newSizeStr);
			if (newSize <= 0) {
				sendResponse(exchange, "new_size must be a positive integer");
				return;
			}
			sendResponse(exchange, resizeStruct(structName, newSize));
		} catch (NumberFormatException e) {
			sendResponse(exchange, "new_size must be a valid integer");
		}
	}

	/**
	 * Resizes an existing structure to a new size.
	 *
	 * @param structName the name of the structure to resize
	 * @param newSize   the new size for the structure in bytes
	 * @param category   the category of the structure
	 * @return a message indicating the result of the operation
	 */
	private String resizeStruct(String structName, int newSize) {
		Program program = getCurrentProgram(tool);
		if (program == null)
			return "No program loaded";

		final AtomicReference<String> result = new AtomicReference<>();
		try {
			SwingUtilities.invokeAndWait(() -> {
				int txId = program.startTransaction("Resize Struct");
				boolean success = false;
				try {
					DataTypeManager dtm = program.getDataTypeManager();
					CategoryPath path = new CategoryPath("/");
					DataType dt = dtm.getDataType(path, structName);
					if (dt == null || !(dt instanceof Structure)) {
						result.set("Error: Struct " + structName + " not found");
						return;
					}
					
					Structure struct = (Structure) dt;
					int currentSize = struct.getLength();
					
					if (currentSize == newSize) {
						result.set("Struct " + structName + " is already " + newSize + " bytes, no change needed");
						success = true;
						return;
					}
					
					// Resize the structure
					if (newSize > currentSize) {
						// Growing the struct - safe operation
						struct.growStructure(newSize - currentSize);
						result.set("Struct " + structName + " successfully resized from " + currentSize + 
								" bytes to " + newSize + " bytes (grown by " + (newSize - currentSize) + " bytes)");
					} else {
						// Shrinking the struct - need to be careful about existing members
						try {
							// Delete components from newSize onwards to shrink the struct
							while (struct.getLength() > newSize) {
								// Find and delete the last component that extends beyond newSize
								boolean foundComponentToDelete = false;
								for (int i = struct.getNumComponents() - 1; i >= 0; i--) {
									int componentOffset = struct.getComponent(i).getOffset();
									if (componentOffset >= newSize) {
										struct.delete(i);
										foundComponentToDelete = true;
										break;
									}
								}
								// If no components to delete but struct is still too big, force resize
								if (!foundComponentToDelete) {
									break;
								}
							}
							// Final resize by setting the structure size directly
							if (struct.getLength() != newSize) {
								struct.setLength(newSize);
							}
							result.set("Struct " + structName + " successfully resized from " + currentSize + 
									" bytes to " + newSize + " bytes (shrunk by " + (currentSize - newSize) + " bytes)");
						} catch (Exception e) {
							result.set("Error: Cannot shrink struct " + structName + " to " + newSize + 
									" bytes - there may be defined members beyond that offset. " +
									"Current size: " + currentSize + " bytes. Error: " + e.getMessage());
							return;
						}
					}
					success = true;
				} catch (Exception e) {
					result.set("Error: Failed to resize struct: " + e.getMessage());
				} finally {
					program.endTransaction(txId, success);
				}
			});
		} catch (InterruptedException | InvocationTargetException e) {
			return "Error: Failed to execute resize struct on Swing thread: " + e.getMessage();
		}
		return result.get();
	}
}