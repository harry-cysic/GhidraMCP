package com.lauriewired.handlers.get;

import com.lauriewired.handlers.Handler;
import com.sun.net.httpserver.HttpExchange;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.listing.Program;

import java.io.IOException;
import java.util.Iterator;

import static com.lauriewired.util.ParseUtils.sendResponse;
import static ghidra.program.util.GhidraProgramUtilities.getCurrentProgram;

/**
 * Handler to list all data types in the current program's data type manager.
 * Responds with a list of data type names and their categories.
 */
public final class ListTypes extends Handler {
	/**
	 * Constructor for ListTypes handler.
	 *
	 * @param tool the PluginTool instance
	 */
	public ListTypes(PluginTool tool) {
		super(tool, "/list_types");
	}

	/**
	 * Handles the HTTP request to list data types.
	 *
	 * @param exchange the HttpExchange instance
	 * @throws IOException if an I/O error occurs
	 */
	@Override
	public void handle(HttpExchange exchange) throws IOException {
		sendResponse(exchange, listTypes());
	}

	/**
	 * Lists all data types in the current program's data type manager.
	 *
	 * @return a string containing the names and categories of all data types
	 */
	private String listTypes() {
		Program program = getCurrentProgram(tool);
		if (program == null)
			return "No program loaded";

		StringBuilder result = new StringBuilder();
		DataTypeManager dtm = program.getDataTypeManager();
		Iterator<DataType> allTypes = dtm.getAllDataTypes();
		
		while (allTypes.hasNext()) {
			DataType dt = allTypes.next();
			String categoryPath = dt.getCategoryPath().getPath();
			result.append(String.format("%s (%s) [%s]\n",
					dt.getName(),
					dt.getDisplayName(),
					categoryPath.equals("/") ? "root" : categoryPath));
		}

		return result.toString();
	}
}